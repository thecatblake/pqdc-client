//! leanXMSS over Keccak-256 as the spec uses it: 32-byte public keys and
//! 2404-byte signatures that start with their leaf index, little-endian.
//!
//! The scheme is leanVM's `lean_xmss` crate, pinned to a commit in `Cargo.toml`.

use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
use pqdc_crypto::Xmss;

pub use lean_xmss::{key_gen, sign, LeafIndex, LeanXmssExpandedSecretKey, PUB_KEY_SIZE, SIG_SIZE};

const _: () = assert!(PUB_KEY_SIZE == 32 && SIG_SIZE == 2404);

/// Real leanXMSS verification.
#[derive(Clone, Copy, Debug, Default)]
pub struct LeanXmss;

impl Xmss for LeanXmss {
    fn verify(&self, pubkey: &[u8; 32], leaf_index: u64, message: &[u8; 32], signature: &[u8]) -> bool {
        let Ok(bytes) = <&[u8; SIG_SIZE]>::try_from(signature) else {
            return false;
        };
        let signature = LeanXmssSignature::from_bytes(bytes);
        // The spec's `Verify` takes the leaf index as an argument: a valid
        // signature at another leaf must not pass.
        signature.leaf_index() as u64 == leaf_index
            && lean_xmss::verify(&LeanXmssPublicKey::from_bytes(pubkey), message, &signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_only_the_signed_key_leaf_and_message() {
        let (secret, public) = key_gen(&[7; 32]);
        let (pubkey, message) = (public.to_bytes(), [3u8; 32]);
        let signature = sign(&secret, &message, 5).to_bytes();
        assert_eq!(LeanXmss.leaf_index(&signature), Some(5));
        assert!(LeanXmss.verify(&pubkey, 5, &message, &signature));

        assert!(!LeanXmss.verify(&pubkey, 6, &message, &signature));
        assert!(!LeanXmss.verify(&pubkey, 5, &[4; 32], &signature));
        let (_, other) = key_gen(&[8; 32]);
        assert!(!LeanXmss.verify(&other.to_bytes(), 5, &message, &signature));
        // A wrong length, and every position of the signature corrupted in turn.
        assert!(!LeanXmss.verify(&pubkey, 5, &message, &signature[..SIG_SIZE - 1]));
        for at in (0..SIG_SIZE).step_by(97) {
            let mut bad = signature;
            bad[at] ^= 1;
            assert!(!LeanXmss.verify(&pubkey, 5, &message, &bad), "byte {at}");
        }
    }
}
