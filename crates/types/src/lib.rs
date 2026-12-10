//! pq-dc consensus types: containers, constants, presets and configuration.
//!
//! Spec baseline: `ethereum/consensus-specs`, branch `pq-dc`,
//! `specs/_features/pq/` at commit `bde2349e`.
//!
//! The preset is chosen at compile time: mainnet by default, minimal with the
//! `minimal` feature. Container shapes depend on it.

pub mod config;
pub mod constants;
mod containers;

/// The preset this crate was built with.
pub mod preset {
    #[cfg(not(feature = "minimal"))]
    mod mainnet;
    #[cfg(not(feature = "minimal"))]
    pub use mainnet::*;

    #[cfg(feature = "minimal")]
    mod minimal;
    #[cfg(feature = "minimal")]
    pub use minimal::*;

    /// `PAYLOAD_TIMELY_THRESHOLD`
    pub const PAYLOAD_TIMELY_THRESHOLD: u64 = PTC_SIZE / 2;
    /// `DATA_AVAILABILITY_TIMELY_THRESHOLD`
    pub const DATA_AVAILABILITY_TIMELY_THRESHOLD: u64 = PTC_SIZE / 2;
    /// `TIMEOUT_DELAY_SLOTS`
    pub const TIMEOUT_DELAY_SLOTS: u64 = SLOTS_PER_ROUND;
}

pub use config::Config;
pub use containers::*;
pub use pqdc_ssz::{
    BitVector, ByteList, FixedBytes, List, ProgressiveBitList, ProgressiveList, Root, Ssz, Vector,
    U256,
};
