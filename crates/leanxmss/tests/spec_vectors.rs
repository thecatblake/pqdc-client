//! Signatures made by the pq-dc Python spec (`eth_consensus_specs.utils.xmss`
//! with XMSS active, which signs with EthLib 0.3.0) must verify here.
//! Each line of `spec_vectors.txt`: public key, leaf index, message, signature.

use pqdc_crypto::Xmss;
use pqdc_leanxmss::LeanXmss;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn signatures_of_the_python_spec_verify() {
    let vectors = include_str!("spec_vectors.txt");
    assert_eq!(vectors.lines().count(), 3);
    for line in vectors.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let pubkey: [u8; 32] = unhex(fields[0]).try_into().unwrap();
        let leaf_index: u64 = fields[1].parse().unwrap();
        let message: [u8; 32] = unhex(fields[2]).try_into().unwrap();
        let signature = unhex(fields[3]);
        assert_eq!(LeanXmss.leaf_index(&signature), Some(leaf_index));
        assert!(LeanXmss.verify(&pubkey, leaf_index, &message, &signature), "leaf {leaf_index}");
        assert!(!LeanXmss.verify(&pubkey, leaf_index + 1, &message, &signature));
        let mut other = message;
        other[31] ^= 1;
        assert!(!LeanXmss.verify(&pubkey, leaf_index, &other, &signature));
    }
}
