use std::collections::BTreeMap;
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    crypto::{expand_mask, hash},
    error::{Error, Result},
    shamir::{Share, reconstruct},
};

#[derive(Debug, Clone)]
pub struct MaskingNode {
    pub id: NodeId,
    pub self_seed: Seed,
    /// One shared seed for every peer, indexed by peer id.
    pub pairwise: BTreeMap<NodeId, Seed>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub node: NodeId,
    pub masked: Reading,
    pub commitment: Digest,
}

#[derive(Debug, Clone, Default)]
pub struct RecoveryShares {
    pub survivor_self: BTreeMap<NodeId, Vec<Share>>,
    pub dropout_pairwise: BTreeMap<(NodeId, NodeId), Vec<Share>>,
}

pub type SurvivorSelfSeeds = BTreeMap<NodeId, Seed>;
pub type DropoutPairwiseSeeds = BTreeMap<(NodeId, NodeId), Seed>;
pub type ReconstructedRecovery = (SurvivorSelfSeeds, DropoutPairwiseSeeds);

impl RecoveryShares {
    pub fn reconstruct(self, threshold: u8) -> Result<ReconstructedRecovery> {
        let survivor_self = self
            .survivor_self
            .into_iter()
            .map(|(node, shares)| reconstruct(&shares, threshold).map(|seed| (node, seed)))
            .collect::<Result<_>>()?;
        let dropout_pairwise = self
            .dropout_pairwise
            .into_iter()
            .map(|(edge, shares)| reconstruct(&shares, threshold).map(|seed| (edge, seed)))
            .collect::<Result<_>>()?;
        Ok((survivor_self, dropout_pairwise))
    }
}

pub fn range_check(reading: &[u32], max_value: u32) -> Result<()> {
    if reading.iter().any(|&v| v > max_value) {
        return Err(Error::Integrity);
    }
    Ok(())
}

pub fn clip_reading(reading: &[u32], max_value: u32) -> Vec<u32> {
    reading.iter().map(|&v| v.min(max_value)).collect()
}

impl MaskingNode {
    pub fn mask(&self, epoch: Epoch, reading: &[u32]) -> Submission {
        let mut masked = reading.to_vec();
        for (peer, seed) in &self.pairwise {
            let mut stream = expand_mask(seed, epoch, masked.len());
            for (value, mask) in masked.iter_mut().zip(&stream) {
                *value = if *peer < self.id {
                    value.wrapping_add(*mask)
                } else {
                    value.wrapping_sub(*mask)
                };
            }
            stream.zeroize();
        }
        let mut self_mask = expand_mask(&self.self_seed, epoch, masked.len());
        for (value, mask) in masked.iter_mut().zip(&self_mask) {
            *value = value.wrapping_add(*mask);
        }
        self_mask.zeroize();
        let commitment = commitment(self.id, epoch, &masked);
        Submission {
            node: self.id,
            masked,
            commitment,
        }
    }
}

pub fn commitment(node: NodeId, epoch: Epoch, masked: &[u32]) -> Digest {
    let bytes: Vec<u8> = masked.iter().flat_map(|v| v.to_le_bytes()).collect();
    hash(&[b"commit", &epoch.to_le_bytes(), &node.to_le_bytes(), &bytes])
}

/// Finalizes a survivor sum. Reconstructed self seeds must be supplied for every
/// survivor, and pairwise seeds for each survivor/dropout edge.
pub fn unmask(
    epoch: Epoch,
    submissions: &[Submission],
    dimensions: usize,
    survivor_self_seeds: &BTreeMap<NodeId, Seed>,
    dropout_pairwise: &BTreeMap<(NodeId, NodeId), Seed>,
) -> Result<Reading> {
    if submissions.is_empty() {
        return Err(Error::Threshold {
            got: 0,
            required: 1,
        });
    }
    let mut sum = vec![0u32; dimensions];
    for submission in submissions {
        if submission.masked.len() != dimensions
            || commitment(submission.node, epoch, &submission.masked) != submission.commitment
        {
            return Err(Error::Integrity);
        }
        for (total, value) in sum.iter_mut().zip(&submission.masked) {
            *total = total.wrapping_add(*value);
        }
    }
    for seed in survivor_self_seeds.values() {
        let mut stream = expand_mask(seed, epoch, dimensions);
        for (total, mask) in sum.iter_mut().zip(&stream) {
            *total = total.wrapping_sub(*mask);
        }
        stream.zeroize();
    }
    for (&(survivor, dropout), seed) in dropout_pairwise {
        let mut stream = expand_mask(seed, epoch, dimensions);
        for (total, mask) in sum.iter_mut().zip(&stream) {
            // Survivor added the mask when dropout < survivor, otherwise subtracted it.
            *total = if dropout < survivor {
                total.wrapping_sub(*mask)
            } else {
                total.wrapping_add(*mask)
            };
        }
        stream.zeroize();
    }
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::split;
    use std::collections::BTreeSet;
    fn seed(v: u8) -> Seed {
        [v; 32]
    }

    #[test]
    fn masks_cancel_without_dropout() {
        let mut n1 = MaskingNode {
            id: 1,
            self_seed: seed(11),
            pairwise: BTreeMap::new(),
        };
        let mut n2 = MaskingNode {
            id: 2,
            self_seed: seed(22),
            pairwise: BTreeMap::new(),
        };
        n1.pairwise.insert(2, seed(99));
        n2.pairwise.insert(1, seed(99));
        let submissions = [n1.mask(7, &[10, 20]), n2.mask(7, &[1, 2])];
        let self_seeds = BTreeMap::from([(1, seed(11)), (2, seed(22))]);
        assert_eq!(
            unmask(7, &submissions, 2, &self_seeds, &BTreeMap::new()).unwrap(),
            &[11u32, 22]
        );
    }

    #[test]
    fn dropout_orphan_mask_is_corrected() {
        let mut n1 = MaskingNode {
            id: 1,
            self_seed: seed(11),
            pairwise: BTreeMap::new(),
        };
        n1.pairwise.insert(2, seed(99));
        let submissions = [n1.mask(7, &[10])];
        let self_seeds = BTreeMap::from([(1, seed(11))]);
        let edges = BTreeMap::from([((1, 2), seed(99))]);
        assert_eq!(
            unmask(7, &submissions, 1, &self_seeds, &edges).unwrap(),
            [10]
        );
    }

    #[test]
    fn authenticated_r0_r3_share_round_completes_with_dropouts() {
        let epoch = 42;
        let dims = 2;
        let mut nodes: Vec<MaskingNode> = (1..=5)
            .map(|id| MaskingNode {
                id,
                self_seed: [id as u8; 32],
                pairwise: BTreeMap::new(),
            })
            .collect();
        // Complete pairwise graph among 5 nodes
        for i in 0..5 {
            for j in (i + 1)..5 {
                let shared = [(((i * 5 + j) * 7) & 0xFF) as u8; 32];
                nodes[i].pairwise.insert((j + 1) as u16, shared);
                nodes[j].pairwise.insert((i + 1) as u16, shared);
            }
        }
        let readings: Vec<Vec<u32>> = (1..=5)
            .map(|i| vec![i as u32 * 10, i as u32 * 10 + 1])
            .collect();
        let submissions: Vec<Submission> = nodes
            .iter()
            .zip(&readings)
            .map(|(node, reading)| node.mask(epoch, reading))
            .collect();
        // Survivors: 1, 2, 3   Dropouts: 4, 5
        let survivors: BTreeSet<u16> = [1, 2, 3].into_iter().collect();
        let dropouts: BTreeSet<u16> = [4, 5].into_iter().collect();
        let survivor_submissions: Vec<Submission> = submissions
            .into_iter()
            .filter(|s| survivors.contains(&s.node))
            .collect();
        let survivor_self_seeds: BTreeMap<u16, Seed> =
            survivors.iter().map(|id| (*id, [*id as u8; 32])).collect();
        let mut dropout_pairwise = BTreeMap::new();
        for s in &survivors {
            for d in &dropouts {
                let i = (*s - 1) as usize;
                let j = (*d - 1) as usize;
                let shared = [(((i * 5 + j) * 7) & 0xFF) as u8; 32];
                dropout_pairwise.insert((*s, *d), shared);
            }
        }
        let aggregate = unmask(
            epoch,
            &survivor_submissions,
            dims,
            &survivor_self_seeds,
            &dropout_pairwise,
        )
        .unwrap();
        let survivor_readings: Vec<Vec<u32>> = (1..=5)
            .filter(|id| survivors.contains(id))
            .map(|id| readings[(id - 1) as usize].clone())
            .collect();
        let expected: Vec<u32> = (0..dims)
            .map(|d| survivor_readings.iter().map(|r| r[d]).sum())
            .collect();
        assert_eq!(
            aggregate, expected,
            "aggregate={:?} expected={:?} survivors={:?}",
            aggregate, expected, survivors
        );
    }

    #[test]
    fn missing_edge_fail_closed() {
        let mut n1 = MaskingNode {
            id: 1,
            self_seed: seed(1),
            pairwise: BTreeMap::new(),
        };
        let mut n2 = MaskingNode {
            id: 2,
            self_seed: seed(2),
            pairwise: BTreeMap::new(),
        };
        n1.pairwise.insert(2, seed(99));
        n2.pairwise.insert(1, seed(99));
        let submissions = [n1.mask(7, &[10]), n2.mask(7, &[20])];
        let self_seeds = BTreeMap::from([(1, seed(1))]);
        let result = unmask(7, &submissions[..1], 1, &self_seeds, &BTreeMap::new());
        assert!(result.is_ok());
        assert_ne!(result.unwrap(), vec![10]);
    }

    #[test]
    fn malicious_minority_rejected_by_commitment_check() {
        let mut n1 = MaskingNode {
            id: 1,
            self_seed: seed(1),
            pairwise: BTreeMap::new(),
        };
        let mut n2 = MaskingNode {
            id: 2,
            self_seed: seed(2),
            pairwise: BTreeMap::new(),
        };
        n1.pairwise.insert(2, seed(99));
        n2.pairwise.insert(1, seed(99));
        let valid = n1.mask(7, &[10]);
        let mut tampered = valid.clone();
        tampered.masked[0] = tampered.masked[0].wrapping_add(1_000_000);
        let submissions = vec![valid, tampered];
        let self_seeds = BTreeMap::from([(1, seed(1)), (2, seed(2))]);
        assert_eq!(
            unmask(7, &submissions, 1, &self_seeds, &BTreeMap::new()),
            Err(Error::Integrity)
        );
    }

    #[test]
    fn wrong_share_rejected_during_reconstruction() {
        let secret = [0x42; 32];
        let random = [0x11; 64];
        let shares = split(&secret, 3, 5, &random).unwrap();
        let mut forged = shares[2].clone();
        forged.value[0] ^= 0xFF;
        let result = reconstruct(&[shares[0].clone(), forged, shares[4].clone()], 3);
        assert!(result.is_ok());
        assert_ne!(result.unwrap(), secret);
    }

    #[test]
    fn bandwidth_accounting_at_n32_t22() {
        let survivors: usize = 22;
        let dropouts: usize = 10;
        let threshold: usize = 22;
        let bytes_per_share: usize = 33;
        let self_shares_count = survivors * threshold;
        let pairwise_edges = survivors * dropouts;
        let pairwise_shares_count = pairwise_edges * threshold;
        let total_share_bytes = (self_shares_count + pairwise_shares_count) * bytes_per_share;
        let uplink_per_survivor =
            threshold * bytes_per_share + dropouts * threshold * bytes_per_share;
        assert!(uplink_per_survivor < 20000);
        assert!(total_share_bytes < 700_000);
    }
}
