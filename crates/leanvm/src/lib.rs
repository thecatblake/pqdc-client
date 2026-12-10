//! `body.proof` as a leanVM STARK: one proof that every public key of every
//! statement signed the statement's message with leanXMSS.
//!
//! leanVM is `rec_aggregation` of the upstream repository, pinned to a commit
//! in `Cargo.toml`.
//!
//! # What the proof does not bind
//!
//! A leanVM claim is `(public key, message)`: the key signed the message *at
//! whatever leaf its signature carries*. The spec's statement also names the
//! leaf index, and its reference stand-in checks it. This backend cannot: a
//! proof made from a signature at another leaf verifies here. The messages
//! are signing roots with their domain, so a signature for one duty still
//! does not pass for another; what is lost is the check that the signer used
//! the leaf the spec assigns. Until leanVM's claims carry the leaf index (or
//! the spec drops it from the statement), this is a known gap of this backend.
//!
//! # Planning
//!
//! A proposer that holds the signatures proves all statements of a block in
//! one call to [`Aggregator::prove`]: one proof without recursion, the
//! cheapest plan. [`Aggregator::merge`] is for proofs received ready-made;
//! it recurses, [`MAX_RECURSIONS`] children per node.

use std::sync::Mutex;

use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, SIG_SIZE};
use pqdc_crypto::{AggregateStatement, AggregateVerifier, Aggregator};
use rec_aggregation::{aggregate, AggregateClaims, AggregateProof, OutputClaims, MAX_RECURSIONS};

pub use rec_aggregation::warm_up;

/// leanVM allows one `aggregate` call at a time in a process.
static PROVER: Mutex<()> = Mutex::new(());

/// Proofs by leanVM.
#[derive(Clone, Copy, Debug)]
pub struct LeanVmProofs {
    /// The logarithm of the inverse code rate, 1 to 4: higher gives smaller
    /// proofs and slower proving.
    pub log_inv_rate: usize,
}

impl Default for LeanVmProofs {
    fn default() -> Self {
        Self { log_inv_rate: 1 }
    }
}

/// The claims of `statements`: their distinct `(public key, message)` pairs, sorted.
fn claims(statements: &[AggregateStatement]) -> AggregateClaims {
    let mut lean_xmss: Vec<_> = statements
        .iter()
        .flat_map(|statement| {
            statement.pubkeys.iter().map(|pubkey| (LeanXmssPublicKey::from_bytes(pubkey), statement.message))
        })
        .collect();
    lean_xmss.sort_unstable();
    lean_xmss.dedup();
    AggregateClaims { lean_xmss, ..Default::default() }
}

impl AggregateVerifier for LeanVmProofs {
    fn verify_aggregates(&self, statements: &[AggregateStatement], proof: &[u8]) -> bool {
        let claims = claims(statements);
        // Nothing to prove has the empty proof, as leanVM makes no proof of nothing.
        if claims.lean_xmss.is_empty() {
            return proof.is_empty();
        }
        AggregateProof::from_bytes(proof).is_some_and(|proof| proof.verify(&claims))
    }
}

impl LeanVmProofs {
    fn aggregate(
        &self,
        children: &[(AggregateClaims, AggregateProof)],
        raw: Vec<(LeanXmssPublicKey, [u8; 32], LeanXmssSignature)>,
    ) -> Result<(AggregateClaims, AggregateProof), String> {
        let _one_at_a_time = PROVER.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        aggregate(children, raw, Vec::new(), None, OutputClaims::All, self.log_inv_rate)
            .map_err(|error| format!("leanVM: {error}"))
    }
}

impl Aggregator for LeanVmProofs {
    fn prove(&self, statements: &[AggregateStatement], signatures: &[Vec<Vec<u8>>]) -> Result<Vec<u8>, String> {
        if statements.len() != signatures.len() {
            return Err("signatures do not match the statements".into());
        }
        let mut raw = Vec::new();
        for (statement, signatures) in statements.iter().zip(signatures) {
            if statement.pubkeys.len() != signatures.len() {
                return Err("signatures do not match the statements".into());
            }
            for (pubkey, signature) in statement.pubkeys.iter().zip(signatures) {
                let bytes = <&[u8; SIG_SIZE]>::try_from(&signature[..]).map_err(|_| "a signature of the wrong size")?;
                let signature = LeanXmssSignature::from_bytes(bytes);
                // The proof will not say at which leaf: check it here at least.
                if signature.leaf_index() as u64 != statement.leaf_index {
                    return Err("a signature at the wrong leaf".into());
                }
                raw.push((LeanXmssPublicKey::from_bytes(pubkey), statement.message, signature));
            }
        }
        // One signature for each claim
        raw.sort_unstable_by_key(|(pubkey, message, _)| (*pubkey, *message));
        raw.dedup_by_key(|(pubkey, message, _)| (*pubkey, *message));
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.aggregate(&[], raw)?.1.to_bytes())
    }

    fn merge(&self, parts: &[(Vec<AggregateStatement>, Vec<u8>)]) -> Result<Vec<u8>, String> {
        let mut nodes = Vec::new();
        for (statements, proof) in parts {
            let claims = claims(statements);
            if claims.lean_xmss.is_empty() {
                continue;
            }
            let proof = AggregateProof::from_bytes(proof).ok_or("a part is not a leanVM proof")?;
            nodes.push((claims, proof));
        }
        // Recurse until one proof is left.
        while nodes.len() > 1 {
            let mut parents = Vec::new();
            for children in nodes.chunks(MAX_RECURSIONS) {
                parents.push(self.aggregate(children, Vec::new())?);
            }
            nodes = parents;
        }
        Ok(nodes.pop().map(|(_, proof)| proof.to_bytes()).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn proves_merges_and_verifies_statements() {
        let keys: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..3u8).map(|i| scope.spawn(move || lean_xmss::key_gen(&[i + 1; 32]))).collect();
            handles.into_iter().map(|handle| handle.join().unwrap()).collect()
        });
        let pubkey = |i: usize| keys[i].1.to_bytes();
        let sign = |i: usize, leaf: u32, message: [u8; 32]| lean_xmss::sign(&keys[i].0, &message, leaf).to_bytes().to_vec();
        // Two keys sign one message at one leaf; one of them and a third sign another.
        let first = AggregateStatement { pubkeys: vec![pubkey(0), pubkey(1)], leaf_index: 7, message: [1; 32] };
        let second = AggregateStatement { pubkeys: vec![pubkey(1), pubkey(2)], leaf_index: 9, message: [2; 32] };
        let first_signatures = vec![sign(0, 7, [1; 32]), sign(1, 7, [1; 32])];
        let second_signatures = vec![sign(1, 9, [2; 32]), sign(2, 9, [2; 32])];
        let proofs = LeanVmProofs::default();
        warm_up();

        let start = Instant::now();
        let both = [first.clone(), second.clone()];
        let flat = proofs.prove(&both, &[first_signatures.clone(), second_signatures.clone()]).unwrap();
        eprintln!("one proof of 4 signatures: {} bytes in {:?}", flat.len(), start.elapsed());
        let start = Instant::now();
        assert!(proofs.verify_aggregates(&both, &flat));
        eprintln!("verified in {:?}", start.elapsed());
        // Not a proof of less, of more, or of other messages; and not any bytes.
        assert!(!proofs.verify_aggregates(&[first.clone()], &flat));
        let other = AggregateStatement { message: [3; 32], ..second.clone() };
        assert!(!proofs.verify_aggregates(&[first.clone(), other], &flat));
        let mut bad = flat.clone();
        let middle = bad.len() / 2;
        bad[middle] ^= 1;
        assert!(!proofs.verify_aggregates(&both, &bad));
        assert!(!proofs.verify_aggregates(&both, &[]));
        // Nothing has the empty proof only.
        assert_eq!(proofs.prove(&[], &[]).unwrap(), Vec::<u8>::new());
        assert!(proofs.verify_aggregates(&[], &[]) && !proofs.verify_aggregates(&[], &flat));

        // Proofs made apart merge into a proof of both.
        let a = proofs.prove(&[first.clone()], &[first_signatures.clone()]).unwrap();
        let b = proofs.prove(&[second.clone()], &[second_signatures]).unwrap();
        assert!(proofs.verify_aggregates(&[first.clone()], &a) && !proofs.verify_aggregates(&both, &a));
        let start = Instant::now();
        let merged = proofs.merge(&[(vec![first.clone()], a), (vec![second.clone()], b)]).unwrap();
        eprintln!("merged two proofs: {} bytes in {:?}", merged.len(), start.elapsed());
        assert!(proofs.verify_aggregates(&both, &merged));

        // A signature at another leaf than the statement's is refused by the prover.
        let wrong_leaf = vec![sign(0, 8, [1; 32]), first_signatures[1].clone()];
        assert!(proofs.prove(&[first.clone()], &[wrong_leaf]).is_err());
        // An invalid signature makes no proof.
        let forged = vec![first_signatures[1].clone(), first_signatures[1].clone()];
        assert!(proofs.prove(&[first], &[forged]).is_err());
    }
}
