//! SSZ serialization and merkleization for the pq-dc consensus types.
//!
//! Covers the classic shapes (uints, booleans, byte vectors, vectors, lists,
//! bit vectors, containers) and the progressive shapes the pq-dc spec is built
//! on: `ProgressiveList` and `ProgressiveBitList` (EIP-7916) and
//! `ProgressiveContainer` (EIP-7495).

mod bytes;
mod collections;
mod container;
pub mod merkle;

pub use bytes::{ByteList, FixedBytes, U256};
pub use collections::{BitVector, List, ProgressiveBitList, ProgressiveList, Vector};
pub use container::{fixed_part_len, sum_fixed_sizes, ContainerDecoder, ContainerEncoder};
#[cfg(feature = "asm")]
pub use merkle::AsmHasher;
pub use merkle::{Chunk, DefaultHasher, Sha2Hasher, SszHasher};

/// A hash tree root.
pub type Root = FixedBytes<32>;

/// Bytes of an offset in the fixed part of a variable-size value.
pub const BYTES_PER_LENGTH_OFFSET: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input length does not match what the type requires.
    InvalidLength { expected: usize, actual: usize },
    /// An offset is out of order, out of bounds, or leaves a gap.
    InvalidOffset,
    /// A boolean byte other than 0 or 1.
    InvalidBoolean(u8),
    /// A bitfield with a missing delimiter or non-zero padding bits.
    InvalidBitfield,
    /// A value holds more elements than its type allows.
    LimitExceeded { limit: usize, actual: usize },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ssz: {self:?}")
    }
}

impl std::error::Error for Error {}

/// A type with an SSZ encoding and a hash tree root.
pub trait Ssz: Sized {
    /// Encoded size, or `None` when it varies with the value.
    const FIXED_SIZE: Option<usize>;

    /// Whether elements of this type share chunks inside a collection
    /// (uints and booleans) instead of contributing one root each.
    const BASIC: bool = false;

    /// Append the encoding to `out`.
    fn ssz_append(&self, out: &mut Vec<u8>);

    /// Decode from exactly `bytes`.
    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error>;

    /// The hash tree root under hasher `H`.
    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk;

    fn to_ssz_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.ssz_append(&mut out);
        out
    }

    /// The hash tree root under SHA-256, computed by [`DefaultHasher`].
    fn hash_tree_root(&self) -> Root {
        FixedBytes(self.hash_tree_root_with::<DefaultHasher>())
    }
}

macro_rules! impl_uint {
    ($($ty:ty),*) => {$(
        impl Ssz for $ty {
            const FIXED_SIZE: Option<usize> = Some(std::mem::size_of::<$ty>());
            const BASIC: bool = true;

            fn ssz_append(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let array = bytes.try_into().map_err(|_| Error::InvalidLength {
                    expected: std::mem::size_of::<$ty>(),
                    actual: bytes.len(),
                })?;
                Ok(<$ty>::from_le_bytes(array))
            }

            fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
                let mut chunk = merkle::ZERO_CHUNK;
                chunk[..std::mem::size_of::<$ty>()].copy_from_slice(&self.to_le_bytes());
                chunk
            }
        }
    )*};
}

impl_uint!(u8, u16, u32, u64);

impl Ssz for bool {
    const FIXED_SIZE: Option<usize> = Some(1);
    const BASIC: bool = true;

    fn ssz_append(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, Error> {
        match bytes {
            [0] => Ok(false),
            [1] => Ok(true),
            [other] => Err(Error::InvalidBoolean(*other)),
            _ => Err(Error::InvalidLength { expected: 1, actual: bytes.len() }),
        }
    }

    fn hash_tree_root_with<H: SszHasher>(&self) -> Chunk {
        let mut chunk = merkle::ZERO_CHUNK;
        chunk[0] = *self as u8;
        chunk
    }
}

/// Declare an SSZ `Container`: a struct whose tree has one leaf per field.
///
/// ```ignore
/// ssz_container! {
///     pub struct Checkpoint { pub epoch: u64, pub root: Root }
/// }
/// ```
#[macro_export]
macro_rules! ssz_container {
    ($(#[$meta:meta])* pub struct $name:ident { $(pub $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),* }

        impl $crate::Ssz for $name {
            const FIXED_SIZE: Option<usize> =
                $crate::sum_fixed_sizes(&[$(<$ty as $crate::Ssz>::FIXED_SIZE),*]);

            fn ssz_append(&self, out: &mut Vec<u8>) {
                $crate::__ssz_container_codec!(@encode self, out, $($field : $ty),*);
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, $crate::Error> {
                $crate::__ssz_container_codec!(@decode bytes, $($field : $ty),*)
            }

            fn hash_tree_root_with<H: $crate::SszHasher>(&self) -> $crate::Chunk {
                let leaves = [$($crate::Ssz::hash_tree_root_with::<H>(&self.$field)),*];
                $crate::merkle::merkleize::<H>(&leaves, leaves.len())
            }
        }
    };
}

/// Declare an SSZ `ProgressiveContainer` (EIP-7495): a struct whose fields
/// keep their tree positions across versions.
///
/// The bracketed list is the active-fields layout, one `1` or `0` per tree
/// position; fields are declared in the order of the `1`s.
///
/// ```ignore
/// ssz_progressive_container! {
///     [1, 1, 0, 1]
///     pub struct Example { pub a: u64, pub b: u64, pub c: u64 }
/// }
/// ```
#[macro_export]
macro_rules! ssz_progressive_container {
    ([$($active:literal),* $(,)?]
     $(#[$meta:meta])* pub struct $name:ident { $(pub $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),* }

        impl $name {
            /// The active-fields layout, one entry per tree position.
            pub const ACTIVE_FIELDS: &'static [bool] = &[$($active == 1),*];
        }

        impl $crate::Ssz for $name {
            const FIXED_SIZE: Option<usize> =
                $crate::sum_fixed_sizes(&[$(<$ty as $crate::Ssz>::FIXED_SIZE),*]);

            fn ssz_append(&self, out: &mut Vec<u8>) {
                $crate::__ssz_container_codec!(@encode self, out, $($field : $ty),*);
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, $crate::Error> {
                $crate::__ssz_container_codec!(@decode bytes, $($field : $ty),*)
            }

            fn hash_tree_root_with<H: $crate::SszHasher>(&self) -> $crate::Chunk {
                let field_roots = [$($crate::Ssz::hash_tree_root_with::<H>(&self.$field)),*];
                let mut field_roots = field_roots.iter();
                let leaves: Vec<$crate::Chunk> = Self::ACTIVE_FIELDS
                    .iter()
                    .map(|active| match active {
                        true => *field_roots.next().expect("one field per active position"),
                        false => $crate::merkle::ZERO_CHUNK,
                    })
                    .collect();
                assert!(field_roots.next().is_none(), "one active position per field");
                let root = $crate::merkle::merkleize_progressive::<H>(&leaves);
                $crate::merkle::mix_in_active_fields::<H>(&root, Self::ACTIVE_FIELDS)
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ssz_container_codec {
    (@encode $self:ident, $out:ident, $($field:ident : $ty:ty),*) => {{
        let sizes = [$(<$ty as $crate::Ssz>::FIXED_SIZE),*];
        let mut encoder = $crate::ContainerEncoder::new($crate::fixed_part_len(&sizes));
        $(encoder.field(&$self.$field);)*
        encoder.finish($out);
    }};
    (@decode $bytes:ident, $($field:ident : $ty:ty),*) => {{
        let sizes = [$(<$ty as $crate::Ssz>::FIXED_SIZE),*];
        let mut decoder = $crate::ContainerDecoder::new($bytes, &sizes)?;
        Ok(Self { $($field: decoder.field::<$ty>()?),* })
    }};
}

#[cfg(test)]
mod tests;
