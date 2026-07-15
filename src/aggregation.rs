use std::collections::BTreeMap;
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    crypto::{expand_mask, hash},
    error::{Error, Result},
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
        let submissions = vec![n1.mask(7, &[10, 20]), n2.mask(7, &[1, 2])];
        let self_seeds = BTreeMap::from([(1, seed(11)), (2, seed(22))]);
        assert_eq!(
            unmask(7, &submissions, 2, &self_seeds, &BTreeMap::new()).unwrap(),
            vec![11, 22]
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
        let submissions = vec![n1.mask(7, &[10])];
        let self_seeds = BTreeMap::from([(1, seed(11))]);
        let edges = BTreeMap::from([((1, 2), seed(99))]);
        assert_eq!(
            unmask(7, &submissions, 1, &self_seeds, &edges).unwrap(),
            vec![10]
        );
    }
}
