use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    accumulator::EpochAccumulator,
    aggregation::{Submission, unmask},
    error::{Error, Result},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregatorState {
    Idle,
    Advertised,
    Collecting,
    RosterCommitted,
    Unmasking,
    Finalized,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivorRoster {
    pub epoch: Epoch,
    pub survivors: BTreeSet<NodeId>,
    pub dropouts: BTreeSet<NodeId>,
}

impl SurvivorRoster {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.epoch.to_le_bytes().to_vec();
        for set in [&self.survivors, &self.dropouts] {
            out.push(set.len() as u8);
            for id in set {
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub epoch: Epoch,
    pub aggregate: Reading,
    pub accumulator: Digest,
    pub root: Digest,
    pub survivor_bitmap: u64,
    pub signature: Vec<u8>,
}

impl Attestation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-v1/attestation".to_vec();
        out.extend_from_slice(&self.epoch.to_le_bytes());
        for value in &self.aggregate {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&self.accumulator);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.survivor_bitmap.to_le_bytes());
        out
    }
}

pub trait AttestationSigner {
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}
pub trait AttestationVerifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

pub struct Aggregator {
    pub state: AggregatorState,
    members: BTreeSet<NodeId>,
    threshold: usize,
    dimensions: usize,
    epoch: Epoch,
    previous_chain: Digest,
    submissions: BTreeMap<NodeId, Submission>,
    roster: Option<SurvivorRoster>,
}

impl Aggregator {
    pub fn new(
        members: impl IntoIterator<Item = NodeId>,
        threshold: usize,
        dimensions: usize,
        previous_chain: Digest,
    ) -> Result<Self> {
        let members: BTreeSet<_> = members.into_iter().collect();
        if threshold == 0 || threshold > members.len() || 2 * threshold <= members.len() {
            return Err(Error::InvalidConfig("invalid aggregation threshold"));
        }
        Ok(Self {
            state: AggregatorState::Idle,
            members,
            threshold,
            dimensions,
            epoch: 0,
            previous_chain,
            submissions: BTreeMap::new(),
            roster: None,
        })
    }

    pub fn advertise(&mut self, epoch: Epoch) -> Result<()> {
        if self.state != AggregatorState::Idle
            && self.state != AggregatorState::Finalized
            && self.state != AggregatorState::Failed
        {
            return Err(Error::InvalidState);
        }
        if epoch <= self.epoch {
            return Err(Error::Replay);
        }
        self.epoch = epoch;
        self.submissions.clear();
        self.roster = None;
        self.state = AggregatorState::Collecting;
        Ok(())
    }

    pub fn submit(&mut self, submission: Submission) -> Result<()> {
        if self.state != AggregatorState::Collecting {
            return Err(Error::InvalidState);
        }
        if !self.members.contains(&submission.node) || submission.masked.len() != self.dimensions {
            return Err(Error::RosterMismatch);
        }
        if self
            .submissions
            .insert(submission.node, submission)
            .is_some()
        {
            return Err(Error::DuplicateId);
        }
        Ok(())
    }

    pub fn freeze_roster(&mut self) -> Result<&SurvivorRoster> {
        if self.state != AggregatorState::Collecting {
            return Err(Error::InvalidState);
        }
        let survivors = self.submissions.keys().copied().collect::<BTreeSet<_>>();
        if survivors.len() < self.threshold {
            self.state = AggregatorState::Failed;
            return Err(Error::Threshold {
                got: survivors.len(),
                required: self.threshold,
            });
        }
        let dropouts = self.members.difference(&survivors).copied().collect();
        self.roster = Some(SurvivorRoster {
            epoch: self.epoch,
            survivors,
            dropouts,
        });
        self.state = AggregatorState::RosterCommitted;
        Ok(self.roster.as_ref().unwrap())
    }

    pub fn finalize(
        &mut self,
        survivor_self_seeds: &BTreeMap<NodeId, Seed>,
        dropout_pairwise: &BTreeMap<(NodeId, NodeId), Seed>,
        signer: &impl AttestationSigner,
    ) -> Result<(Attestation, EpochAccumulator)> {
        if self.state != AggregatorState::RosterCommitted {
            return Err(Error::InvalidState);
        }
        let roster = self.roster.as_ref().unwrap();
        if survivor_self_seeds.keys().copied().collect::<BTreeSet<_>>() != roster.survivors {
            return Err(Error::RosterMismatch);
        }
        for &(survivor, dropout) in dropout_pairwise.keys() {
            if !roster.survivors.contains(&survivor) || !roster.dropouts.contains(&dropout) {
                return Err(Error::RosterMismatch);
            }
        }
        self.state = AggregatorState::Unmasking;
        let submissions: Vec<_> = self.submissions.values().cloned().collect();
        let aggregate = unmask(
            self.epoch,
            &submissions,
            self.dimensions,
            survivor_self_seeds,
            dropout_pairwise,
        )?;
        let commitments = submissions.iter().map(|s| (s.node, s.commitment)).collect();
        let accumulator = EpochAccumulator::build(self.epoch, self.previous_chain, commitments)?;
        let mut attestation = Attestation {
            epoch: self.epoch,
            aggregate,
            accumulator: accumulator.chain,
            root: accumulator.root,
            survivor_bitmap: accumulator.survivor_bitmap,
            signature: Vec::new(),
        };
        attestation.signature = signer.sign(&attestation.signing_bytes());
        self.previous_chain = accumulator.chain;
        self.state = AggregatorState::Finalized;
        Ok((attestation, accumulator))
    }
}

pub fn verify_attestation(
    attestation: &Attestation,
    previous_chain: &Digest,
    verifier: &impl AttestationVerifier,
) -> Result<()> {
    if !verifier.verify(&attestation.signing_bytes(), &attestation.signature) {
        return Err(Error::Authentication);
    }
    let expected = crate::crypto::hash(&[
        b"chain",
        previous_chain,
        &attestation.epoch.to_le_bytes(),
        &attestation.root,
        &attestation.survivor_bitmap.to_le_bytes(),
    ]);
    if expected != attestation.accumulator {
        return Err(Error::Integrity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash;
    struct TestSigner;
    impl AttestationSigner for TestSigner {
        fn sign(&self, m: &[u8]) -> Vec<u8> {
            hash(&[b"test", m]).to_vec()
        }
    }
    impl AttestationVerifier for TestSigner {
        fn verify(&self, m: &[u8], s: &[u8]) -> bool {
            s == hash(&[b"test", m])
        }
    }

    #[test]
    fn epoch_fails_closed_below_threshold() {
        let mut a = Aggregator::new(1..=4, 3, 1, [0; 32]).unwrap();
        a.advertise(1).unwrap();
        assert!(matches!(a.freeze_roster(), Err(Error::Threshold { .. })));
        assert_eq!(a.state, AggregatorState::Failed);
    }
}
