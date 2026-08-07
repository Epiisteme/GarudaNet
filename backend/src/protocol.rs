use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    accumulator::{EpochAccumulator, Witness, verify_witness},
    aggregation::{RecoveryShares, Submission, unmask},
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
pub struct SignedSurvivorRoster {
    pub roster: SurvivorRoster,
    pub signature: Vec<u8>,
}

impl SignedSurvivorRoster {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-v1/survivor-roster".to_vec();
        out.extend_from_slice(&self.roster.encode());
        out
    }

    pub fn verify(&self, verifier: &impl AttestationVerifier) -> Result<()> {
        if verifier.verify(&self.signing_bytes(), &self.signature) {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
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
impl<T: AttestationVerifier + ?Sized> AttestationVerifier for Box<T> {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        (**self).verify(message, signature)
    }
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
    signed_roster: Option<SignedSurvivorRoster>,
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
            signed_roster: None,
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
        self.signed_roster = None;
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

    pub fn freeze_roster(
        &mut self,
        signer: &impl AttestationSigner,
    ) -> Result<&SignedSurvivorRoster> {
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
        let roster = SurvivorRoster {
            epoch: self.epoch,
            survivors,
            dropouts,
        };
        let mut signed = SignedSurvivorRoster {
            roster: roster.clone(),
            signature: Vec::new(),
        };
        signed.signature = signer.sign(&signed.signing_bytes());
        self.roster = Some(roster);
        self.signed_roster = Some(signed);
        self.state = AggregatorState::RosterCommitted;
        Ok(self.signed_roster.as_ref().unwrap())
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
        if self.signed_roster.is_none() {
            return Err(Error::InvalidState);
        }
        if survivor_self_seeds.keys().copied().collect::<BTreeSet<_>>() != roster.survivors {
            return Err(Error::RosterMismatch);
        }
        for &(survivor, dropout) in dropout_pairwise.keys() {
            if !roster.survivors.contains(&survivor) || !roster.dropouts.contains(&dropout) {
                return Err(Error::RosterMismatch);
            }
        }
        let required_edges = roster.survivors.len() * roster.dropouts.len();
        if dropout_pairwise.len() != required_edges
            || roster.survivors.iter().any(|survivor| {
                roster
                    .dropouts
                    .iter()
                    .any(|dropout| !dropout_pairwise.contains_key(&(*survivor, *dropout)))
            })
        {
            return Err(Error::RosterMismatch);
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

    pub fn finalize_from_shares(
        &mut self,
        recovery: RecoveryShares,
        signer: &impl AttestationSigner,
    ) -> Result<(Attestation, EpochAccumulator)> {
        let threshold = u8::try_from(self.threshold)
            .map_err(|_| Error::InvalidConfig("threshold exceeds share domain"))?;
        let (mut survivor_self, mut dropout_pairwise) = recovery.reconstruct(threshold)?;
        let result = self.finalize(&survivor_self, &dropout_pairwise, signer);
        survivor_self.values_mut().for_each(Seed::zeroize);
        dropout_pairwise.values_mut().for_each(Seed::zeroize);
        result
    }
}

/// Stateful gateway acceptance policy. It prevents accepting a correctly
/// signed attestation with a stale epoch, undersized roster, unknown member,
/// or wrong aggregate dimension.
pub struct GatewayPolicy {
    allowed_members: u64,
    threshold: u32,
    dimensions: usize,
    last_epoch: Epoch,
    previous_chain: Digest,
}

impl GatewayPolicy {
    pub fn new(
        members: impl IntoIterator<Item = NodeId>,
        threshold: usize,
        dimensions: usize,
        last_epoch: Epoch,
        previous_chain: Digest,
    ) -> Result<Self> {
        let mut allowed_members = 0u64;
        let mut count = 0usize;
        for id in members {
            if id == 0 || id > 64 || allowed_members & (1u64 << (id - 1)) != 0 {
                return Err(Error::InvalidConfig(
                    "gateway member ids must be unique 1..=64",
                ));
            }
            allowed_members |= 1u64 << (id - 1);
            count += 1;
        }
        if threshold == 0 || threshold > count || 2 * threshold <= count || dimensions == 0 {
            return Err(Error::InvalidConfig("invalid gateway policy"));
        }
        Ok(Self {
            allowed_members,
            threshold: threshold as u32,
            dimensions,
            last_epoch,
            previous_chain,
        })
    }

    pub fn verify_and_advance(
        &mut self,
        attestation: &Attestation,
        verifier: &impl AttestationVerifier,
    ) -> Result<()> {
        if attestation.epoch <= self.last_epoch {
            return Err(Error::Replay);
        }
        if attestation.aggregate.len() != self.dimensions
            || attestation.survivor_bitmap & !self.allowed_members != 0
            || attestation.survivor_bitmap.count_ones() < self.threshold
        {
            return Err(Error::RosterMismatch);
        }
        verify_attestation(attestation, &self.previous_chain, verifier)?;
        self.last_epoch = attestation.epoch;
        self.previous_chain = attestation.accumulator;
        Ok(())
    }

    /// Full accumulator-consistency check for audit/release paths where the
    /// gateway has requested one witness for every counted contribution.
    pub fn verify_with_witnesses_and_advance(
        &mut self,
        attestation: &Attestation,
        witnesses: &[Witness],
        verifier: &impl AttestationVerifier,
    ) -> Result<()> {
        let mut witnessed = 0u64;
        for witness in witnesses {
            if witness.epoch != attestation.epoch
                || witness.node == 0
                || witness.node > 64
                || !verify_witness(witness, &attestation.root)
            {
                return Err(Error::Integrity);
            }
            let bit = 1u64 << (witness.node - 1);
            if witnessed & bit != 0 {
                return Err(Error::DuplicateId);
            }
            witnessed |= bit;
        }
        if witnessed != attestation.survivor_bitmap {
            return Err(Error::RosterMismatch);
        }
        self.verify_and_advance(attestation, verifier)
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
        assert!(matches!(
            a.freeze_roster(&TestSigner),
            Err(Error::Threshold { .. })
        ));
        assert_eq!(a.state, AggregatorState::Failed);
    }

    #[test]
    fn dropout_finalization_requires_every_orphaned_pairwise_mask() {
        let mut a = Aggregator::new(1..=3, 2, 1, [0; 32]).unwrap();
        a.advertise(1).unwrap();
        let node = |id, self_seed| crate::aggregation::MaskingNode {
            id,
            self_seed: [self_seed; 32],
            pairwise: BTreeMap::from([(3, [9; 32])]),
        };
        a.submit(node(1, 1).mask(1, &[10])).unwrap();
        a.submit(node(2, 2).mask(1, &[20])).unwrap();
        let signed = a.freeze_roster(&TestSigner).unwrap().clone();
        signed.verify(&TestSigner).unwrap();
        let self_seeds = BTreeMap::from([(1, [1; 32]), (2, [2; 32])]);
        assert_eq!(
            a.finalize(&self_seeds, &BTreeMap::new(), &TestSigner)
                .unwrap_err(),
            Error::RosterMismatch
        );
    }

    #[test]
    fn threshold_shares_finalize_and_gateway_rejects_replay() {
        use crate::{
            aggregation::{MaskingNode, RecoveryShares},
            shamir::split,
        };

        let mut nodes: Vec<_> = (1..=3)
            .map(|id| MaskingNode {
                id,
                self_seed: [id as u8; 32],
                pairwise: BTreeMap::new(),
            })
            .collect();
        for (left, right, value) in [(1, 2, 12), (1, 3, 13), (2, 3, 23)] {
            nodes[left - 1].pairwise.insert(right as u16, [value; 32]);
            nodes[right - 1].pairwise.insert(left as u16, [value; 32]);
        }
        let mut aggregator = Aggregator::new(1..=3, 2, 1, [0; 32]).unwrap();
        aggregator.advertise(1).unwrap();
        let submissions: Vec<_> = nodes
            .iter()
            .zip([10, 20, 30])
            .map(|(node, reading)| node.mask(1, &[reading]))
            .collect();
        for submission in &submissions {
            aggregator.submit(submission.clone()).unwrap();
        }
        aggregator.freeze_roster(&TestSigner).unwrap();
        let survivor_self = nodes
            .iter()
            .map(|node| {
                let shares = split(&node.self_seed, 2, 3, &[node.id as u8; 32]).unwrap();
                (node.id, vec![shares[0].clone(), shares[2].clone()])
            })
            .collect();
        let (attestation, accumulator) = aggregator
            .finalize_from_shares(
                RecoveryShares {
                    survivor_self,
                    dropout_pairwise: BTreeMap::new(),
                },
                &TestSigner,
            )
            .unwrap();
        assert_eq!(attestation.aggregate, vec![60]);
        let mut gateway = GatewayPolicy::new(1..=3, 2, 1, 0, [0; 32]).unwrap();
        let witnesses: Vec<_> = submissions
            .iter()
            .map(|submission| {
                accumulator
                    .witness(submission.node, submission.commitment)
                    .unwrap()
            })
            .collect();
        gateway
            .verify_with_witnesses_and_advance(&attestation, &witnesses, &TestSigner)
            .unwrap();
        assert_eq!(
            gateway.verify_and_advance(&attestation, &TestSigner),
            Err(Error::Replay)
        );
    }
}
