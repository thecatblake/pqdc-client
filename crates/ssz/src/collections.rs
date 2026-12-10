//! Vectors, lists and bitfields, bounded and progressive.

use crate::container::{decode_sequence, encode_sequence};
use crate::merkle::{
    bits_to_bytes, merkleize, merkleize_progressive, mix_in_u64, pack_bits, pack_bytes, Chunk,
    SszHasher,
};
use crate::{Error, Ssz};

/// The leaves of a sequence: packed encodings for basic elements, one root
/// per element otherwise.
fn sequence_chunks<T: Ssz, H: SszHasher>(items: &[T]) -> Vec<Chunk> {
    if T::BASIC {
        let mut bytes = Vec::with_capacity(items.len() * T::FIXED_SIZE.unwrap_or(0));
        for item in items {
            item.ssz_append(&mut bytes);
        }
        pack_bytes(&bytes)
    } else {
        items.iter().map(|item| item.hash_tree_root_with::<H>()).collect()
    }
}

/// Chunk capacity of a sequence type holding up to `count` elements.
fn chunk_limit<T: Ssz>(count: usize) -> usize {
    if T::BASIC {
        (count * T::FIXED_SIZE.expect("basic types are fixed-size")).div_ceil(32)
    } else {
        count
    }
}

/// `Vector[T, N]`: exactly `N` elements.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Vector<T, const N: usize>(Vec<T>);

impl<T, const N: usize> Vector<T, N> {
    pub fn new(items: Vec<T>) -> Result<Self, Error> {
        if items.len() != N {
            return Err(Error::InvalidLength { expected: N, actual: items.len() });
        }
        Ok(Self(items))
    }
}

impl<T: Default, const N: usize> Default for Vector<T, N> {
    fn default() -> Self {
        Self((0..N).map(|_| T::default()).collect())
    }
}

impl<T, const N: usize> std::ops::Deref for Vector<T, N> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const N: usize> std::ops::DerefMut for Vector<T, N> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: std::fmt::Debug, const N: usize> std::fmt::Debug for Vector<T, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: Ssz, const N: usize> Ssz for Vector<T, N> {
    const FIXED_SIZE: Option<usize> = match T::FIXED_SIZE {
        Some(size) => Some(size * N),
        None => None,
    };

    fn ssz_append(&self, out: &mut Vec<u8>) {
        encode_sequence(&self.0, out);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::new(decode_sequence(bytes)?)
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        merkleize::<H>(&sequence_chunks::<T, H>(&self.0), chunk_limit::<T>(N))
    }
}

/// `List[T, N]`: at most `N` elements.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct List<T, const N: usize>(Vec<T>);

impl<T, const N: usize> List<T, N> {
    pub fn new(items: Vec<T>) -> Result<Self, Error> {
        if items.len() > N {
            return Err(Error::LimitExceeded { limit: N, actual: items.len() });
        }
        Ok(Self(items))
    }

    pub fn push(&mut self, item: T) -> Result<(), Error> {
        if self.0.len() >= N {
            return Err(Error::LimitExceeded { limit: N, actual: self.0.len() + 1 });
        }
        self.0.push(item);
        Ok(())
    }

    /// Remove the first `count` elements.
    pub fn drain_front(&mut self, count: usize) {
        self.0.drain(..count.min(self.0.len()));
    }

    pub fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.0.retain(keep);
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl<T, const N: usize> Default for List<T, N> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const N: usize> std::ops::Deref for List<T, N> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const N: usize> std::ops::DerefMut for List<T, N> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: std::fmt::Debug, const N: usize> std::fmt::Debug for List<T, N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: Ssz, const N: usize> Ssz for List<T, N> {
    const FIXED_SIZE: Option<usize> = None;

    fn ssz_append(&self, out: &mut Vec<u8>) {
        encode_sequence(&self.0, out);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::new(decode_sequence(bytes)?)
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        let root = merkleize::<H>(&sequence_chunks::<T, H>(&self.0), chunk_limit::<T>(N));
        mix_in_u64::<H>(&root, self.0.len() as u64)
    }
}

/// `ProgressiveList[T]` (EIP-7916): any number of elements, merkleized as a
/// progressive tree so that appending never moves an existing leaf.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProgressiveList<T>(pub Vec<T>);

impl<T> ProgressiveList<T> {
    pub fn new(items: Vec<T>) -> Self {
        Self(items)
    }
}

impl<T> Default for ProgressiveList<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> From<Vec<T>> for ProgressiveList<T> {
    fn from(items: Vec<T>) -> Self {
        Self(items)
    }
}

impl<T> std::ops::Deref for ProgressiveList<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<T> std::ops::DerefMut for ProgressiveList<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.0
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for ProgressiveList<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T: Ssz> Ssz for ProgressiveList<T> {
    const FIXED_SIZE: Option<usize> = None;

    fn ssz_append(&self, out: &mut Vec<u8>) {
        encode_sequence(&self.0, out);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(decode_sequence(bytes)?))
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        let root = merkleize_progressive::<H>(&sequence_chunks::<T, H>(&self.0));
        mix_in_u64::<H>(&root, self.0.len() as u64)
    }
}

/// `BitVector[N]`: exactly `N` bits.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BitVector<const N: usize>(Vec<bool>);

impl<const N: usize> BitVector<N> {
    pub fn new(bits: Vec<bool>) -> Result<Self, Error> {
        if bits.len() != N {
            return Err(Error::InvalidLength { expected: N, actual: bits.len() });
        }
        Ok(Self(bits))
    }
}

impl<const N: usize> Default for BitVector<N> {
    fn default() -> Self {
        Self(vec![false; N])
    }
}

impl<const N: usize> std::ops::Deref for BitVector<N> {
    type Target = [bool];
    fn deref(&self) -> &[bool] {
        &self.0
    }
}

impl<const N: usize> std::ops::DerefMut for BitVector<N> {
    fn deref_mut(&mut self) -> &mut [bool] {
        &mut self.0
    }
}

impl<const N: usize> std::fmt::Debug for BitVector<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_bits(&self.0, f)
    }
}

impl<const N: usize> Ssz for BitVector<N> {
    const FIXED_SIZE: Option<usize> = Some(N.div_ceil(8));

    fn ssz_append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&bits_to_bytes(&self.0));
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let expected = N.div_ceil(8);
        if bytes.len() != expected {
            return Err(Error::InvalidLength { expected, actual: bytes.len() });
        }
        let bits = bytes_to_bits(bytes);
        // Bits past the declared length must be clear.
        if bits[N..].iter().any(|bit| *bit) {
            return Err(Error::InvalidBitfield);
        }
        Ok(Self(bits[..N].to_vec()))
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        merkleize::<H>(&pack_bits(&self.0), N.div_ceil(256))
    }
}

/// `ProgressiveBitList` (EIP-7916): any number of bits.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ProgressiveBitList(pub Vec<bool>);

impl ProgressiveBitList {
    pub fn new(bits: Vec<bool>) -> Self {
        Self(bits)
    }
}

impl std::ops::Deref for ProgressiveBitList {
    type Target = Vec<bool>;
    fn deref(&self) -> &Vec<bool> {
        &self.0
    }
}

impl std::ops::DerefMut for ProgressiveBitList {
    fn deref_mut(&mut self) -> &mut Vec<bool> {
        &mut self.0
    }
}

impl std::fmt::Debug for ProgressiveBitList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt_bits(&self.0, f)
    }
}

impl Ssz for ProgressiveBitList {
    const FIXED_SIZE: Option<usize> = None;

    fn ssz_append(&self, out: &mut Vec<u8>) {
        // Data bits, then one delimiter bit that marks the length.
        let mut bits = self.0.clone();
        bits.push(true);
        out.extend_from_slice(&bits_to_bytes(&bits));
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let last = *bytes.last().ok_or(Error::InvalidBitfield)?;
        if last == 0 {
            return Err(Error::InvalidBitfield);
        }
        let delimiter = (bytes.len() - 1) * 8 + (7 - last.leading_zeros() as usize);
        let mut bits = bytes_to_bits(bytes);
        bits.truncate(delimiter);
        Ok(Self(bits))
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        let root = merkleize_progressive::<H>(&pack_bits(&self.0));
        mix_in_u64::<H>(&root, self.0.len() as u64)
    }
}

fn bytes_to_bits(bytes: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        for position in 0..8 {
            bits.push(byte >> position & 1 == 1);
        }
    }
    bits
}

fn fmt_bits(bits: &[bool], f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "0b")?;
    for bit in bits {
        write!(f, "{}", *bit as u8)?;
    }
    Ok(())
}
