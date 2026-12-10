//! Merkleization: the bounded binary tree and the progressive tree of EIP-7916.

use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// A 32-byte Merkle chunk.
pub type Chunk = [u8; 32];

pub const ZERO_CHUNK: Chunk = [0u8; 32];

/// Deepest tree a type can declare. A list limit of `2**40` needs 40 levels;
/// 64 covers every `usize` limit.
pub const MAX_DEPTH: usize = 64;

/// The hash function under SSZ merkleization.
///
/// This is the swap point for a faster or verified backend (for example
/// `ssz-asm`): a replacement implements this trait and is checked against
/// [`Sha2Hasher`] by differential tests before it is used.
pub trait SszHasher {
    /// Hash the concatenation of two chunks.
    fn hash_pair(left: &Chunk, right: &Chunk) -> Chunk;

    /// Root of an all-zero tree with `2**depth` leaves.
    fn zero_hash(depth: usize) -> Chunk;
}

/// SHA-256 from the `sha2` crate.
pub struct Sha2Hasher;

impl SszHasher for Sha2Hasher {
    fn hash_pair(left: &Chunk, right: &Chunk) -> Chunk {
        let mut hasher = Sha256::new();
        hasher.update(left);
        hasher.update(right);
        hasher.finalize().into()
    }

    fn zero_hash(depth: usize) -> Chunk {
        static TABLE: OnceLock<[Chunk; MAX_DEPTH + 1]> = OnceLock::new();
        TABLE.get_or_init(|| {
            let mut table = [ZERO_CHUNK; MAX_DEPTH + 1];
            for i in 1..=MAX_DEPTH {
                table[i] = Self::hash_pair(&table[i - 1], &table[i - 1]);
            }
            table
        })[depth]
    }
}

/// SHA-256 from `ssz-asm`: on x86-64 with the SHA extensions, the assembly
/// routine `ssz_hash_pair`, proved in Lean to compute SHA-256 of its 64-byte
/// input; elsewhere that crate's portable fallback.
#[cfg(feature = "asm")]
pub struct AsmHasher;

#[cfg(feature = "asm")]
impl SszHasher for AsmHasher {
    fn hash_pair(left: &Chunk, right: &Chunk) -> Chunk {
        ssz_asm::hash_pair(left, right)
    }

    fn zero_hash(depth: usize) -> Chunk {
        static TABLE: OnceLock<[Chunk; MAX_DEPTH + 1]> = OnceLock::new();
        TABLE.get_or_init(|| {
            let mut table = [ZERO_CHUNK; MAX_DEPTH + 1];
            for i in 1..=MAX_DEPTH {
                table[i] = Self::hash_pair(&table[i - 1], &table[i - 1]);
            }
            table
        })[depth]
    }
}

/// The hasher behind [`Ssz::hash_tree_root`](crate::Ssz::hash_tree_root).
#[cfg(feature = "asm")]
pub type DefaultHasher = AsmHasher;
#[cfg(not(feature = "asm"))]
pub type DefaultHasher = Sha2Hasher;

/// Number of levels above the leaves of a tree with room for `limit` leaves.
fn depth_for(limit: usize) -> usize {
    if limit <= 1 {
        0
    } else {
        (usize::BITS - (limit - 1).leading_zeros()) as usize
    }
}

/// Root of the binary tree over `chunks`, zero-padded to `limit` leaves
/// rounded up to a power of two.
///
/// Panics if `chunks.len() > limit`: every caller derives the limit from the
/// type, and the type bounds the value.
pub fn merkleize<H: SszHasher>(chunks: &[Chunk], limit: usize) -> Chunk {
    assert!(chunks.len() <= limit.max(1), "merkleize: {} chunks over limit {}", chunks.len(), limit);
    let depth = depth_for(limit);
    if chunks.is_empty() {
        return H::zero_hash(depth);
    }
    let mut layer: Vec<Chunk> = chunks.to_vec();
    for level in 0..depth {
        if layer.len() == 1 {
            // Only the left spine remains: every sibling is a zero subtree.
            layer[0] = H::hash_pair(&layer[0], &H::zero_hash(level));
            continue;
        }
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let right = if pair.len() == 2 { pair[1] } else { H::zero_hash(level) };
            next.push(H::hash_pair(&pair[0], &right));
        }
        layer = next;
    }
    layer[0]
}

/// Root of the progressive tree over `chunks` (EIP-7916): a right-leaning
/// spine whose n-th subtree holds `4**n` chunks, closed by a zero node.
pub fn merkleize_progressive<H: SszHasher>(chunks: &[Chunk]) -> Chunk {
    // Split into levels of 1, 4, 16, ... chunks, then fold from the deepest.
    let mut levels: Vec<(&[Chunk], usize)> = Vec::new();
    let mut rest = chunks;
    let mut width = 1usize;
    while !rest.is_empty() {
        let take = rest.len().min(width);
        levels.push((&rest[..take], width));
        rest = &rest[take..];
        width = width.saturating_mul(4);
    }
    let mut root = ZERO_CHUNK;
    for (level_chunks, level_width) in levels.into_iter().rev() {
        root = H::hash_pair(&merkleize::<H>(level_chunks, level_width), &root);
    }
    root
}

/// Hash `root` against the little-endian word of `value`.
pub fn mix_in_u64<H: SszHasher>(root: &Chunk, value: u64) -> Chunk {
    let mut word = ZERO_CHUNK;
    word[..8].copy_from_slice(&value.to_le_bytes());
    H::hash_pair(root, &word)
}

/// Hash `root` against the active-fields word of a progressive container
/// (EIP-7495): one bit per position, lowest position first.
pub fn mix_in_active_fields<H: SszHasher>(root: &Chunk, active_fields: &[bool]) -> Chunk {
    assert!(active_fields.len() <= 256);
    let mut word = ZERO_CHUNK;
    for (position, active) in active_fields.iter().enumerate() {
        if *active {
            word[position / 8] |= 1 << (position % 8);
        }
    }
    H::hash_pair(root, &word)
}

/// Split bytes into chunks, zero-padding the last one.
pub fn pack_bytes(bytes: &[u8]) -> Vec<Chunk> {
    bytes
        .chunks(32)
        .map(|part| {
            let mut chunk = ZERO_CHUNK;
            chunk[..part.len()].copy_from_slice(part);
            chunk
        })
        .collect()
}

/// Pack bits little-endian within each byte, with no delimiter bit.
pub fn pack_bits(bits: &[bool]) -> Vec<Chunk> {
    pack_bytes(&bits_to_bytes(bits))
}

pub(crate) fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (position, bit) in bits.iter().enumerate() {
        if *bit {
            bytes[position / 8] |= 1 << (position % 8);
        }
    }
    bytes
}
