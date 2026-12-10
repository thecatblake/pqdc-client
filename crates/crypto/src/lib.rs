//! Cryptography behind traits, so each backend can be swapped (EthLib,
//! leanVM, verified assembly) once it passes differential tests.
//!
//! Shipped so far: the hash, the hash-based VRF, the KZG trait, and the *test-mode* signature backends that the
//! pq-dc executable spec uses when it generates vectors with XMSS inactive.
//! Real leanXMSS verification and leanVM proof verification plug in here.

use sha2::{Digest, Sha256};

/// A 32-byte hash function.
pub trait Hash {
    fn hash(data: &[u8]) -> [u8; 32];
}

/// SHA-256 from the `sha2` crate.
pub struct Sha2;

impl Hash for Sha2 {
    fn hash(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

/// SHA-256 of `data`, the `hash` of the consensus specs.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha2::hash(data)
}

/// Bytes at the start of a leanXMSS signature that hold its leaf index,
/// little-endian.
pub const XMSS_LEAF_INDEX_SIZE: usize = 4;

/// leanXMSS signature verification.
pub trait Xmss {
    /// Check `signature` over `message` at exactly `leaf_index` of the tree
    /// under `pubkey`.
    fn verify(&self, pubkey: &[u8; 32], leaf_index: u64, message: &[u8; 32], signature: &[u8])
        -> bool;

    /// The leaf index that `signature` carries, read without verifying it.
    fn leaf_index(&self, signature: &[u8]) -> Option<u64> {
        let bytes = signature.get(..XMSS_LEAF_INDEX_SIZE)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?) as u64)
    }
}

/// One statement of an aggregate proof: every key in `pubkeys` signed
/// `message` at `leaf_index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateStatement {
    pub pubkeys: Vec<[u8; 32]>,
    pub leaf_index: u64,
    pub message: [u8; 32],
}

/// Verification of a proof (a leanVM STARK) of XMSS signatures.
pub trait AggregateVerifier {
    fn verify_aggregates(&self, statements: &[AggregateStatement], proof: &[u8]) -> bool;
}

/// The proposer's verifiable random function. In pq-dc it is hash-based: a
/// validator commits to a Merkle tree of per-slot secrets, and the proof for a
/// slot is the leaf (the VRF output) followed by its branch.
pub trait Vrf {
    /// Check that `proof` opens leaf `index` of the tree of `depth` under `root`.
    fn verify(&self, root: &[u8; 32], index: u64, depth: u64, proof: &[[u8; 32]]) -> bool;
}

/// The spec's `is_valid_vrf_proof`, hashing with `H`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MerkleVrf<H = Sha2>(core::marker::PhantomData<H>);

impl MerkleVrf {
    pub const SHA2: MerkleVrf<Sha2> = MerkleVrf(core::marker::PhantomData);
}

impl<H: Hash> Vrf for MerkleVrf<H> {
    fn verify(&self, root: &[u8; 32], index: u64, depth: u64, proof: &[[u8; 32]]) -> bool {
        let Some((leaf, branch)) = proof.split_first() else {
            return false;
        };
        if branch.len() as u64 != depth {
            return false;
        }
        let mut value = *leaf;
        let mut pair = [0u8; 64];
        for (i, sibling) in branch.iter().enumerate() {
            // `index // 2**i % 2`; bits past 63 are zero.
            let bit = if i < 64 { (index >> i) & 1 } else { 0 };
            let (left, right) = if bit == 1 { (sibling, &value) } else { (&value, sibling) };
            pair[..32].copy_from_slice(left);
            pair[32..].copy_from_slice(right);
            value = H::hash(&pair);
        }
        value == *root
    }
}

/// A placeholder VRF tree of `depth` levels: every leaf is `leaf`, so one
/// proof opens every slot. It is **not a VRF**: the output is the same for
/// all slots and public from the first proposal on. A real tree has
/// `2**depth` secret leaves; how they come from the ERC-8517 VRF seed is not
/// specified yet.
///
/// Returns the root and the proof (the leaf, then its branch).
pub fn placeholder_vrf_tree(leaf: [u8; 32], depth: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let mut nodes = vec![leaf];
    for level in 0..depth {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&nodes[level]);
        pair[32..].copy_from_slice(&nodes[level]);
        nodes.push(Sha2::hash(&pair));
    }
    let root = nodes[depth];
    nodes.truncate(depth);
    nodes.insert(0, leaf);
    (root, nodes)
}

/// KZG verification for blob data (PeerDAS cells), over the byte encodings of
/// the spec. The target backend is EthLib.
pub trait Kzg {
    /// The spec's `verify_cell_kzg_proof_batch`: each `cells[i]` is the cell at
    /// `cell_indices[i]` of the blob committed to by `commitments[i]`.
    fn verify_cell_kzg_proof_batch(
        &self,
        commitments: &[[u8; 48]],
        cell_indices: &[u64],
        cells: &[&[u8]],
        proofs: &[[u8; 48]],
    ) -> bool;
}

/// Accepts every signature. Mirrors the spec's `xmss_active = False` mode,
/// in which the reference vectors are generated. **Never use in production.**
#[derive(Clone, Copy, Debug, Default)]
pub struct InsecureAcceptAll;

impl Xmss for InsecureAcceptAll {
    fn verify(&self, _: &[u8; 32], _: u64, _: &[u8; 32], _: &[u8]) -> bool {
        true
    }
}

impl Kzg for InsecureAcceptAll {
    fn verify_cell_kzg_proof_batch(&self, _: &[[u8; 48]], _: &[u64], _: &[&[u8]], _: &[[u8; 48]]) -> bool {
        true
    }
}

impl AggregateVerifier for InsecureAcceptAll {
    fn verify_aggregates(&self, _: &[AggregateStatement], _: &[u8]) -> bool {
        true
    }
}

/// Production of the proofs that an [`AggregateVerifier`] checks.
pub trait Aggregator {
    /// Prove `statements` from `signatures`: for each statement, the
    /// signatures of its public keys in order.
    fn prove(&self, statements: &[AggregateStatement], signatures: &[Vec<Vec<u8>>]) -> Result<Vec<u8>, String>;

    /// Merge proofs of lists of statements into one proof of their concatenation.
    fn merge(&self, parts: &[(Vec<AggregateStatement>, Vec<u8>)]) -> Result<Vec<u8>, String>;
}

fn check_shape(statements: &[AggregateStatement], signatures: &[Vec<Vec<u8>>]) -> Result<(), String> {
    if statements.len() != signatures.len()
        || statements.iter().zip(signatures).any(|(statement, signatures)| statement.pubkeys.len() != signatures.len())
    {
        return Err("signatures do not match the statements".into());
    }
    Ok(())
}

/// With [`InsecureAcceptAll`] as verifier, the proof is empty, as the spec's
/// stub proof.
impl Aggregator for InsecureAcceptAll {
    fn prove(&self, statements: &[AggregateStatement], signatures: &[Vec<Vec<u8>>]) -> Result<Vec<u8>, String> {
        check_shape(statements, signatures).map(|()| Vec::new())
    }

    fn merge(&self, _: &[(Vec<AggregateStatement>, Vec<u8>)]) -> Result<Vec<u8>, String> {
        Ok(Vec::new())
    }
}

impl<X> Aggregator for ConcatenatedSignatures<X> {
    fn prove(&self, statements: &[AggregateStatement], signatures: &[Vec<Vec<u8>>]) -> Result<Vec<u8>, String> {
        check_shape(statements, signatures)?;
        if signatures.iter().flatten().any(|signature| signature.len() != self.signature_size) {
            return Err("a signature of the wrong size".into());
        }
        Ok(signatures.iter().flatten().flatten().copied().collect())
    }

    fn merge(&self, parts: &[(Vec<AggregateStatement>, Vec<u8>)]) -> Result<Vec<u8>, String> {
        Ok(parts.iter().flat_map(|(_, proof)| proof.iter().copied()).collect())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The signer does not hold the key.
    UnknownKey,
    /// The key already signed something else at this leaf. Signing again
    /// would let others forge signatures at it.
    LeafReuse { leaf_index: u64 },
    /// The record of what was signed cannot be read or written.
    Storage(String),
    Failed(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::UnknownKey => write!(f, "the signer does not hold this key"),
            SignError::LeafReuse { leaf_index } => {
                write!(f, "refusing to sign a second message at leaf {leaf_index}")
            }
            SignError::Storage(e) => write!(f, "signing record: {e}"),
            SignError::Failed(e) => write!(f, "signing failed: {e}"),
        }
    }
}

impl std::error::Error for SignError {}

/// The keys of the validators a node runs, and the record of their use.
pub trait Signer {
    fn public_keys(&self) -> Vec<[u8; 32]>;

    /// Sign `message` at `leaf_index`. An implementation that holds real keys
    /// records the message first and refuses a different one at a used leaf.
    fn sign(&self, pubkey: &[u8; 32], leaf_index: u64, message: &[u8; 32]) -> Result<Vec<u8>, SignError>;

    /// The VRF proof of the key for `slot`: the leaf, then its branch.
    fn vrf_proof(&self, pubkey: &[u8; 32], slot: u64) -> Result<Vec<[u8; 32]>, SignError>;

    /// A record kept with the key across restarts, such as its finality
    /// signing record.
    fn load_record(&self, pubkey: &[u8; 32], name: &str) -> Result<Option<Vec<u8>>, SignError>;

    fn store_record(&self, pubkey: &[u8; 32], name: &str, value: &[u8]) -> Result<(), SignError>;
}

/// The spec's reference stand-in for a STARK: the proof is the signatures of
/// every statement, concatenated in order, each checked with `X`.
#[derive(Clone, Copy, Debug)]
pub struct ConcatenatedSignatures<X> {
    pub xmss: X,
    pub signature_size: usize,
}

impl<X: Xmss> AggregateVerifier for ConcatenatedSignatures<X> {
    fn verify_aggregates(&self, statements: &[AggregateStatement], proof: &[u8]) -> bool {
        let mut offset = 0;
        for statement in statements {
            for pubkey in &statement.pubkeys {
                let Some(signature) = proof.get(offset..offset + self.signature_size) else {
                    return false;
                };
                if self.xmss.leaf_index(signature) != Some(statement.leaf_index)
                    || !self.xmss.verify(pubkey, statement.leaf_index, &statement.message, signature)
                {
                    return false;
                }
                offset += self.signature_size;
            }
        }
        offset == proof.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answer() {
        let digest = sha256(b"abc");
        assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);
    }

    #[test]
    fn merkle_vrf_opens_each_leaf_of_a_small_tree() {
        let pair = |a: &[u8; 32], b: &[u8; 32]| sha256(&[&a[..], &b[..]].concat());
        let leaves: [[u8; 32]; 4] = core::array::from_fn(|i| [i as u8 + 1; 32]);
        let (left, right) = (pair(&leaves[0], &leaves[1]), pair(&leaves[2], &leaves[3]));
        let root = pair(&left, &right);
        let vrf = MerkleVrf::SHA2;
        for index in 0..4u64 {
            let i = index as usize;
            let proof = [leaves[i], leaves[i ^ 1], if i < 2 { right } else { left }];
            assert!(vrf.verify(&root, index, 2, &proof));
            // A wrong index, a wrong depth, a wrong leaf, and an empty proof.
            assert!(!vrf.verify(&root, index ^ 1, 2, &proof));
            assert!(!vrf.verify(&root, index, 3, &proof));
            assert!(!vrf.verify(&root, index, 2, &[[9; 32], proof[1], proof[2]]));
        }
        assert!(!vrf.verify(&root, 0, 0, &[]));
        // The placeholder tree opens every slot with one proof.
        let (root, proof) = placeholder_vrf_tree([5; 32], 31);
        for slot in [0, 1, 77, (1 << 31) - 1] {
            assert!(vrf.verify(&root, slot, 31, &proof));
        }
    }

    #[test]
    fn concatenated_signatures_checks_shape() {
        let verifier = ConcatenatedSignatures { xmss: InsecureAcceptAll, signature_size: 8 };
        let statement =
            AggregateStatement { pubkeys: vec![[0; 32], [1; 32]], leaf_index: 7, message: [2; 32] };
        let mut signature = vec![0u8; 8];
        signature[0] = 7;
        let proof = [signature.clone(), signature.clone()].concat();
        assert!(verifier.verify_aggregates(&[statement.clone()], &proof));
        // One signature short, one byte long, and a wrong leaf index.
        assert!(!verifier.verify_aggregates(&[statement.clone()], &signature));
        assert!(!verifier.verify_aggregates(&[statement.clone()], &[proof.clone(), vec![0]].concat()));
        // The aggregator produces exactly the proof the verifier takes.
        let signatures = vec![vec![signature.clone(), signature.clone()]];
        let proved = verifier.prove(&[statement.clone()], &signatures).unwrap();
        assert_eq!(proved, proof);
        assert!(verifier.prove(&[statement.clone()], &[vec![signature.clone()]]).is_err());
        let merged = verifier.merge(&[(vec![statement.clone()], proved.clone()), (vec![statement.clone()], proved)]);
        assert!(verifier.verify_aggregates(&[statement.clone(), statement.clone()], &merged.unwrap()));
        signature[0] = 8;
        assert!(!verifier.verify_aggregates(&[statement], &[signature.clone(), signature].concat()));
    }
}
