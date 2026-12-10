//! The finality signing record of a validator key and the rules that choose
//! its finality attestation (`validator.md`, "Attesting").

use std::collections::{BTreeMap, BTreeSet};

use pqdc_types::*;

/// `FinalitySigningRecord`: what a key has signed in the finality gadget. It
/// persists across restarts and its locks do not expire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinalitySigningRecord {
    /// The first target voted for at each height.
    pub targets: BTreeMap<Height, Root>,
    /// Heights at which a timeout was signed.
    pub timeouts: BTreeSet<Height>,
    /// The block named by a finality vote at each height.
    pub finality_locks: BTreeMap<Height, Root>,
    /// Entries named by any height vote at each height.
    pub entries: BTreeMap<Height, BTreeSet<Root>>,
}

fn is_empty(checkpoint: &HeightCheckpoint) -> bool {
    *checkpoint == HeightCheckpoint::default()
}

/// `get_finality_vote`
pub fn get_finality_vote(
    record: &FinalitySigningRecord,
    justified: &HeightCheckpoint,
    finalized_height: Height,
) -> HeightCheckpoint {
    let (height, root) = (justified.height, justified.root);
    if height <= finalized_height
        || record.targets.get(&height).is_some_and(|target| *target != root)
        || record.timeouts.contains(&height)
        || record.finality_locks.get(&height).is_some_and(|lock| *lock != root)
    {
        return HeightCheckpoint::default();
    }
    justified.clone()
}

/// `get_height_vote`: the target and whether the vote is a timeout.
pub fn get_height_vote(
    record: &FinalitySigningRecord,
    target: &HeightCheckpoint,
    finality: &HeightCheckpoint,
) -> Option<(HeightCheckpoint, bool)> {
    let (height, root) = (target.height, target.root);
    if height == 0 || root.is_zero() {
        return None;
    }
    let mut lock = record.finality_locks.get(&height).copied();
    if !is_empty(finality) && finality.height == height {
        lock = Some(finality.root);
    }
    if record.timeouts.contains(&height) {
        return Some((target.clone(), true));
    }
    if let Some(lock) = lock {
        return (lock == root).then(|| (target.clone(), false));
    }
    let is_first_or_same = record.targets.get(&height).is_none_or(|first| *first == root);
    Some((target.clone(), !is_first_or_same))
}

/// `get_finality_attestation_data`: what to attest, or `None` to stay silent.
pub fn get_finality_attestation_data(
    record: &FinalitySigningRecord,
    target: &HeightCheckpoint,
    justified: &HeightCheckpoint,
    finalized_height: Height,
) -> Option<AttestationData> {
    let mut finality = get_finality_vote(record, justified, finalized_height);
    let (target, timeout) = get_height_vote(record, target, &finality)?;
    let no_entries = BTreeSet::new();
    let entries = record.entries.get(&target.height).unwrap_or(&no_entries);
    if (!timeout && !entries.is_empty()) || entries.contains(&target.root) {
        return None;
    }
    if !is_empty(&finality) && target.height <= finality.height {
        finality = HeightCheckpoint::default();
    }
    Some(AttestationData { target, timeout, finality })
}

/// `record_finality_attestation`: to be persisted before `data` is signed.
pub fn record_finality_attestation(record: &mut FinalitySigningRecord, data: &AttestationData) {
    let (height, root) = (data.target.height, data.target.root);
    record.entries.entry(height).or_default().insert(root);
    if !is_empty(&data.finality) {
        record.finality_locks.insert(data.finality.height, data.finality.root);
    }
    if data.timeout {
        record.timeouts.insert(height);
    } else {
        record.targets.entry(height).or_insert(root);
    }
}

impl FinalitySigningRecord {
    /// Four length-prefixed lists of fixed-size entries.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut list = |entries: Vec<Vec<u8>>| {
            out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
            out.extend(entries.into_iter().flatten());
        };
        let pair = |(height, root): (&Height, &Root)| [&height.to_le_bytes()[..], &root.0].concat();
        list(self.targets.iter().map(pair).collect());
        list(self.timeouts.iter().map(|height| height.to_le_bytes().to_vec()).collect());
        list(self.finality_locks.iter().map(pair).collect());
        list(self.entries.iter().flat_map(|(height, roots)| roots.iter().map(move |root| pair((height, root)))).collect());
        out
    }

    pub fn from_bytes(mut bytes: &[u8]) -> Option<Self> {
        fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
            let (head, tail) = bytes.split_at_checked(count)?;
            *bytes = tail;
            Some(head)
        }
        fn count(bytes: &mut &[u8]) -> Option<u64> {
            Some(u64::from_le_bytes(take(bytes, 8)?.try_into().ok()?))
        }
        fn pair(bytes: &mut &[u8]) -> Option<(Height, Root)> {
            Some((count(bytes)?, FixedBytes(take(bytes, 32)?.try_into().ok()?)))
        }
        let mut record = Self::default();
        for _ in 0..count(&mut bytes)? {
            let (height, root) = pair(&mut bytes)?;
            record.targets.insert(height, root);
        }
        for _ in 0..count(&mut bytes)? {
            record.timeouts.insert(count(&mut bytes)?);
        }
        for _ in 0..count(&mut bytes)? {
            let (height, root) = pair(&mut bytes)?;
            record.finality_locks.insert(height, root);
        }
        for _ in 0..count(&mut bytes)? {
            let (height, root) = pair(&mut bytes)?;
            record.entries.entry(height).or_default().insert(root);
        }
        bytes.is_empty().then_some(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkpoint(height: Height, root: u8) -> HeightCheckpoint {
        HeightCheckpoint { height, root: FixedBytes([root; 32]) }
    }

    #[test]
    fn a_first_vote_names_the_target_and_the_justified_checkpoint() {
        let mut record = FinalitySigningRecord::default();
        let data = get_finality_attestation_data(&record, &checkpoint(3, 3), &checkpoint(2, 2), 1).unwrap();
        assert_eq!(data, AttestationData { target: checkpoint(3, 3), timeout: false, finality: checkpoint(2, 2) });
        record_finality_attestation(&mut record, &data);
        // The same vote is not sent twice, and nothing else at this height
        // unless it is a timeout for another target.
        assert_eq!(get_finality_attestation_data(&record, &checkpoint(3, 3), &checkpoint(2, 2), 1), None);
        let other = get_finality_attestation_data(&record, &checkpoint(3, 9), &checkpoint(2, 2), 1).unwrap();
        assert!(other.timeout);
        record_finality_attestation(&mut record, &other);
        assert_eq!(get_finality_attestation_data(&record, &checkpoint(3, 9), &checkpoint(2, 2), 1), None);
        // Having timed out at height 3, the key never votes to finalize it.
        assert_eq!(get_finality_vote(&record, &checkpoint(3, 3), 1), HeightCheckpoint::default());
    }

    #[test]
    fn a_finality_lock_binds_the_height_vote() {
        let mut record = FinalitySigningRecord::default();
        let data = get_finality_attestation_data(&record, &checkpoint(3, 3), &checkpoint(2, 2), 1).unwrap();
        record_finality_attestation(&mut record, &data);
        assert_eq!(record.finality_locks.get(&2), Some(&FixedBytes([2; 32])));
        // A conflicting justified checkpoint at the locked height gets no finality vote.
        assert_eq!(get_finality_vote(&record, &checkpoint(2, 7), 1), HeightCheckpoint::default());
        // A justified checkpoint that is already final is not voted for, and
        // one at the target's height is dropped from the data.
        assert_eq!(get_finality_vote(&record, &checkpoint(2, 2), 2), HeightCheckpoint::default());
        let data = get_finality_attestation_data(&FinalitySigningRecord::default(), &checkpoint(2, 2), &checkpoint(2, 2), 1);
        assert_eq!(data.unwrap().finality, HeightCheckpoint::default());
        // No target, no vote.
        assert_eq!(get_height_vote(&record, &HeightCheckpoint { height: 4, root: Root::ZERO }, &checkpoint(2, 2)), None);
    }

    #[test]
    fn the_record_round_trips() {
        let mut record = FinalitySigningRecord::default();
        for (target, justified) in [(checkpoint(3, 3), checkpoint(2, 2)), (checkpoint(3, 9), checkpoint(2, 2)), (checkpoint(5, 5), checkpoint(4, 4))] {
            let data = get_finality_attestation_data(&record, &target, &justified, 1).unwrap();
            record_finality_attestation(&mut record, &data);
        }
        assert_eq!(FinalitySigningRecord::from_bytes(&record.to_bytes()), Some(record.clone()));
        assert_eq!(FinalitySigningRecord::from_bytes(&[]), None);
        let mut long = record.to_bytes();
        long.push(0);
        assert_eq!(FinalitySigningRecord::from_bytes(&long), None);
        assert_eq!(FinalitySigningRecord::from_bytes(&FinalitySigningRecord::default().to_bytes()), Some(Default::default()));
    }
}
