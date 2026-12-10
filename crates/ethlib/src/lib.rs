//! EthLib's SHA-256 behind the client's [`Hash`](pqdc_crypto::Hash) trait.
//!
//! The digest is computed by the Lean definition `EthLib.Cryptography.Hash.sha256`,
//! compiled to native code by the Lean compiler, and called through the export
//! `eth_sha256`. Everything is behind the `link` feature.

#![cfg(feature = "link")]

use std::sync::Once;

extern "C" {
    fn pqdc_ethlib_init() -> i32;
    fn pqdc_ethlib_sha256(data: *const u8, len: usize, out: *mut u8);
}

static INIT: Once = Once::new();

/// Initialize the Lean runtime. Idempotent and safe to call from any thread.
pub fn init() {
    INIT.call_once(|| {
        // SAFETY: `Once` makes this the only call, before any other use of the runtime.
        let status = unsafe { pqdc_ethlib_init() };
        assert_eq!(status, 0, "the Lean runtime failed to initialize");
    });
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    init();
    let mut out = [0u8; 32];
    // SAFETY: the shim reads `data.len()` bytes and writes exactly 32.
    unsafe { pqdc_ethlib_sha256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    out
}

/// EthLib's SHA-256 as a [`Hash`](pqdc_crypto::Hash) backend.
pub struct EthLibSha256;

impl pqdc_crypto::Hash for EthLibSha256 {
    fn hash(data: &[u8]) -> [u8; 32] {
        sha256(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqdc_crypto::Hash;
    use sha2::{Digest, Sha256};

    fn reference(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    /// A deterministic byte stream.
    fn bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn known_answers() {
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(EthLibSha256::hash(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn matches_sha2_on_every_length_around_the_block_size() {
        for len in 0..=300 {
            let data = bytes(len, len as u64);
            assert_eq!(sha256(&data), reference(&data), "length {len}");
        }
        let data = bytes(1 << 16, 7);
        assert_eq!(sha256(&data), reference(&data));
    }

    #[test]
    fn callable_from_many_threads_at_once() {
        let handles: Vec<_> = (0..8u64)
            .map(|t| {
                std::thread::spawn(move || {
                    for i in 0..500u64 {
                        let data = bytes(64 + (i as usize % 200), t * 1000 + i);
                        assert_eq!(sha256(&data), reference(&data));
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }
}
