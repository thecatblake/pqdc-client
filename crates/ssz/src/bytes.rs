//! Byte vectors, byte lists and the 256-bit uint.

use crate::merkle::{self, merkleize, mix_in_u64, pack_bytes, Chunk, SszHasher};
use crate::{Error, Ssz};

/// `ByteVector[N]`: exactly `N` bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);

impl<const N: usize> FixedBytes<N> {
    pub const ZERO: Self = Self([0u8; N]);

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> Default for FixedBytes<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> From<[u8; N]> for FixedBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> AsRef<[u8]> for FixedBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> std::fmt::Debug for FixedBytes<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x")?;
        // Long values (signatures) are abbreviated; equality still covers all bytes.
        let shown = if N > 32 { &self.0[..8] } else { &self.0[..] };
        for byte in shown {
            write!(f, "{byte:02x}")?;
        }
        if N > 32 {
            write!(f, "..({N} bytes)")?;
        }
        Ok(())
    }
}

impl<const N: usize> std::fmt::Display for FixedBytes<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0x")?;
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl<const N: usize> Ssz for FixedBytes<N> {
    const FIXED_SIZE: Option<usize> = Some(N);

    fn ssz_append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array =
            bytes.try_into().map_err(|_| Error::InvalidLength { expected: N, actual: bytes.len() })?;
        Ok(Self(array))
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        if N <= 32 {
            let mut chunk = merkle::ZERO_CHUNK;
            chunk[..N].copy_from_slice(&self.0);
            return chunk;
        }
        let chunks = pack_bytes(&self.0);
        merkleize::<H>(&chunks, chunks.len())
    }
}

/// `ByteList[N]`: at most `N` bytes.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ByteList<const N: usize>(Vec<u8>);

impl<const N: usize> ByteList<N> {
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() > N {
            return Err(Error::LimitExceeded { limit: N, actual: bytes.len() });
        }
        Ok(Self(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> std::ops::Deref for ByteList<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> std::fmt::Debug for ByteList<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ByteList({} bytes)", self.0.len())
    }
}

impl<const N: usize> Ssz for ByteList<N> {
    const FIXED_SIZE: Option<usize> = None;

    fn ssz_append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::new(bytes.to_vec())
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        let root = merkleize::<H>(&pack_bytes(&self.0), N.div_ceil(32));
        mix_in_u64::<H>(&root, self.0.len() as u64)
    }
}

/// `uint256`, kept as its little-endian bytes. The consensus layer only
/// carries this value (`base_fee_per_gas`); it never computes with it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u8; 32]);

impl U256 {
    pub fn from_u64(value: u64) -> Self {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        Self(bytes)
    }
}

impl std::fmt::Debug for U256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "U256(0x")?;
        for byte in self.0.iter().rev() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

impl Ssz for U256 {
    const FIXED_SIZE: Option<usize> = Some(32);
    const BASIC: bool = true;

    fn ssz_append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array =
            bytes.try_into().map_err(|_| Error::InvalidLength { expected: 32, actual: bytes.len() })?;
        Ok(Self(array))
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        self.0
    }
}
