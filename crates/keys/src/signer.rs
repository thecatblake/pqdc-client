//! A leanXMSS signer that never signs two messages at one leaf.
//!
//! leanXMSS is stateful: two signatures of one key at one leaf over different
//! messages let others forge. The signer therefore writes the message of a
//! leaf to its database before it signs, and refuses any other message at
//! that leaf, also after a restart. Signing is deterministic, so signing the
//! recorded message again gives the same signature and is allowed.
//!
//! The record is only as good as its database: a key restored without it, or
//! loaded by two signers at once, can reuse a leaf (ERC-8519, "Signing state").

use std::collections::HashMap;

use pqdc_crypto::{placeholder_vrf_tree, SignError, Signer};
use pqdc_leanxmss::{key_gen, sign, LeanXmssExpandedSecretKey};
use pqdc_store::{Database, Table};
use sha2::{Digest, Sha256};

use crate::{
    derivation::{derive_vrf_seed, derive_xmss_seed},
    keystore::{self, Keystore},
};

/// The keys of one validator, expanded from its ERC-8517 account seed.
pub struct ValidatorKey {
    secret: LeanXmssExpandedSecretKey,
    pubkey: [u8; 32],
    vrf_leaf: [u8; 32],
}

impl ValidatorKey {
    /// Generates the leanXMSS key: a few seconds.
    pub fn from_account_seed(account_seed: &[u8; 32]) -> Self {
        let (secret, public) = key_gen(&derive_xmss_seed(account_seed));
        // The leaf of the placeholder VRF tree is public: it must not be the seed.
        let vrf_leaf =
            Sha256::new().chain_update(b"pqdc placeholder VRF leaf").chain_update(derive_vrf_seed(account_seed));
        Self { secret, pubkey: public.to_bytes(), vrf_leaf: vrf_leaf.finalize().into() }
    }

    /// Decrypt `keystore` and check that its seed gives its `pubkey`, as
    /// ERC-8519 requires of a loader.
    pub fn from_keystore(keystore: &Keystore, password: &str) -> Result<Self, keystore::Error> {
        let key = Self::from_account_seed(&keystore.decrypt(password)?);
        if key.pubkey != keystore.pubkey {
            return Err(keystore::Error::PublicKeyMismatch);
        }
        Ok(key)
    }

    pub fn pubkey(&self) -> [u8; 32] {
        self.pubkey
    }

    /// The root of the key's placeholder VRF tree of `depth` levels.
    pub fn vrf_root(&self, depth: usize) -> [u8; 32] {
        placeholder_vrf_tree(self.vrf_leaf, depth).0
    }

    /// Build the part of the key that signs at `leaf_index` now, so that the
    /// first signature there is not late (about as long as generating the key).
    pub fn prepare(&self, leaf_index: u64) {
        if let Ok(leaf_index) = u32::try_from(leaf_index) {
            self.secret.prepare(leaf_index);
        }
    }
}

/// Signs with [`ValidatorKey`]s and records every signed leaf in a database.
pub struct LeanSigner {
    keys: HashMap<[u8; 32], ValidatorKey>,
    db: Box<dyn Database>,
    vrf_depth: usize,
}

fn leaf_key(pubkey: &[u8; 32], leaf_index: u64) -> Vec<u8> {
    [&pubkey[..], &[0], &leaf_index.to_be_bytes()].concat()
}

fn record_key(pubkey: &[u8; 32], name: &str) -> Vec<u8> {
    [&pubkey[..], &[1], name.as_bytes()].concat()
}

fn storage(error: impl std::fmt::Display) -> SignError {
    SignError::Storage(error.to_string())
}

impl LeanSigner {
    /// `db` holds the signing history of `keys`; `vrf_depth` is `VRF_TREE_DEPTH`.
    pub fn new(keys: impl IntoIterator<Item = ValidatorKey>, db: Box<dyn Database>, vrf_depth: usize) -> Self {
        Self { keys: keys.into_iter().map(|key| (key.pubkey, key)).collect(), db, vrf_depth }
    }

    /// [`ValidatorKey::prepare`] for all keys, in parallel.
    pub fn prepare(&self, leaf_indices: &[u64]) {
        std::thread::scope(|scope| {
            for key in self.keys.values() {
                scope.spawn(move || leaf_indices.iter().for_each(|leaf_index| key.prepare(*leaf_index)));
            }
        });
    }

    fn key(&self, pubkey: &[u8; 32]) -> Result<&ValidatorKey, SignError> {
        self.keys.get(pubkey).ok_or(SignError::UnknownKey)
    }
}

impl Signer for LeanSigner {
    fn public_keys(&self) -> Vec<[u8; 32]> {
        self.keys.keys().copied().collect()
    }

    fn sign(&self, pubkey: &[u8; 32], leaf_index: u64, message: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        let key = self.key(pubkey)?;
        let leaf = u32::try_from(leaf_index).map_err(|_| SignError::Failed("the key has no such leaf".into()))?;
        let record = leaf_key(pubkey, leaf_index);
        match self.db.get(Table::Protection, &record).map_err(storage)? {
            Some(signed) if signed != message => return Err(SignError::LeafReuse { leaf_index }),
            Some(_) => {}
            // Recorded before signing: a crash in between costs the leaf, not the key.
            None => self.db.put(Table::Protection, &record, message).map_err(storage)?,
        }
        Ok(sign(&key.secret, message, leaf).to_bytes().to_vec())
    }

    fn vrf_proof(&self, pubkey: &[u8; 32], _slot: u64) -> Result<Vec<[u8; 32]>, SignError> {
        Ok(placeholder_vrf_tree(self.key(pubkey)?.vrf_leaf, self.vrf_depth).1)
    }

    fn load_record(&self, pubkey: &[u8; 32], name: &str) -> Result<Option<Vec<u8>>, SignError> {
        self.key(pubkey)?;
        self.db.get(Table::Protection, &record_key(pubkey, name)).map_err(storage)
    }

    fn store_record(&self, pubkey: &[u8; 32], name: &str, value: &[u8]) -> Result<(), SignError> {
        self.key(pubkey)?;
        self.db.put(Table::Protection, &record_key(pubkey, name), value).map_err(storage)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pqdc_crypto::Xmss;
    use pqdc_leanxmss::LeanXmss;
    use pqdc_store::MemoryDb;

    use super::*;

    #[derive(Clone, Default)]
    struct Shared(Arc<MemoryDb>);

    impl Database for Shared {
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

    #[test]
    fn signs_verifiably_and_never_twice_at_a_leaf() {
        let db = Shared::default();
        let signer = LeanSigner::new([ValidatorKey::from_account_seed(&[3; 32])], Box::new(db.clone()), 31);
        let pubkey = signer.public_keys()[0];
        let signature = signer.sign(&pubkey, 40_000, &[1; 32]).unwrap();
        assert!(LeanXmss.verify(&pubkey, 40_000, &[1; 32], &signature));
        // The same message again is the same signature; another one is refused.
        assert_eq!(signer.sign(&pubkey, 40_000, &[1; 32]).unwrap(), signature);
        assert_eq!(signer.sign(&pubkey, 40_000, &[2; 32]), Err(SignError::LeafReuse { leaf_index: 40_000 }));
        assert!(signer.sign(&pubkey, 40_001, &[2; 32]).is_ok());
        assert_eq!(signer.sign(&[0; 32], 1, &[1; 32]), Err(SignError::UnknownKey));
        assert!(matches!(signer.sign(&pubkey, 1 << 32, &[1; 32]), Err(SignError::Failed(_))));
        signer.store_record(&pubkey, "finality", b"record").unwrap();

        // A new signer on the same database remembers; one without it does not know.
        let restarted = LeanSigner::new([ValidatorKey::from_account_seed(&[3; 32])], Box::new(db), 31);
        assert_eq!(restarted.sign(&pubkey, 40_000, &[2; 32]), Err(SignError::LeafReuse { leaf_index: 40_000 }));
        assert_eq!(restarted.load_record(&pubkey, "finality").unwrap().as_deref(), Some(&b"record"[..]));
        assert_eq!(restarted.load_record(&pubkey, "other").unwrap(), None);

        let proof = restarted.vrf_proof(&pubkey, 9).unwrap();
        let root = ValidatorKey::from_account_seed(&[3; 32]).vrf_root(31);
        assert!(pqdc_crypto::Vrf::verify(&pqdc_crypto::MerkleVrf::SHA2, &root, 9, 31, &proof));
    }

    /// The keystore of ERC-8519's test vector loads, and its `pubkey` is the
    /// one leanVM's leanXMSS generates from the seed.
    #[test]
    fn loads_the_erc_8519_keystore_and_checks_its_public_key() {
        let mut keystore = Keystore::from_json(keystore::tests::SCRYPT_VECTOR).unwrap();
        assert!(ValidatorKey::from_keystore(&keystore, keystore::tests::PASSWORD).is_ok());
        keystore.pubkey[0] ^= 1;
        assert!(matches!(
            ValidatorKey::from_keystore(&keystore, keystore::tests::PASSWORD),
            Err(keystore::Error::PublicKeyMismatch)
        ));
    }
}
