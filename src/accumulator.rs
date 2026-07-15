use crate::{
    Digest, Epoch, NodeId,
    crypto::hash,
    error::{Error, Result},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    pub node: NodeId,
    pub digest: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessStep {
    pub sibling: Digest,
    pub sibling_on_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub epoch: Epoch,
    pub node: NodeId,
    pub commitment: Digest,
    pub path: Vec<WitnessStep>,
}

#[derive(Debug, Clone)]
pub struct EpochAccumulator {
    epoch: Epoch,
    leaves: Vec<Leaf>,
    levels: Vec<Vec<Digest>>,
    pub root: Digest,
    pub chain: Digest,
    pub survivor_bitmap: u64,
}

fn leaf_digest(epoch: Epoch, node: NodeId, commitment: &Digest) -> Digest {
    hash(&[
        b"leaf",
        &epoch.to_le_bytes(),
        &node.to_le_bytes(),
        commitment,
    ])
}

fn parent(left: &Digest, right: &Digest) -> Digest {
    hash(&[b"node", left, right])
}

impl EpochAccumulator {
    pub fn build(
        epoch: Epoch,
        previous_chain: Digest,
        mut commitments: Vec<(NodeId, Digest)>,
    ) -> Result<Self> {
        commitments.sort_by_key(|(id, _)| *id);
        if commitments.is_empty() || commitments.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::DuplicateId);
        }
        let leaves: Vec<_> = commitments
            .iter()
            .map(|(node, c)| Leaf {
                node: *node,
                digest: leaf_digest(epoch, *node, c),
            })
            .collect();
        let mut levels = vec![leaves.iter().map(|l| l.digest).collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let current = levels.last().unwrap();
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for pair in current.chunks(2) {
                next.push(if pair.len() == 2 {
                    parent(&pair[0], &pair[1])
                } else {
                    pair[0]
                });
            }
            levels.push(next);
        }
        let root = levels.last().unwrap()[0];
        let survivor_bitmap = commitments.iter().try_fold(0u64, |bitmap, (id, _)| {
            if *id == 0 || *id > 64 {
                Err(Error::RosterMismatch)
            } else {
                Ok(bitmap | (1u64 << (*id - 1)))
            }
        })?;
        let chain = hash(&[
            b"chain",
            &previous_chain,
            &epoch.to_le_bytes(),
            &root,
            &survivor_bitmap.to_le_bytes(),
        ]);
        Ok(Self {
            epoch,
            leaves,
            levels,
            root,
            chain,
            survivor_bitmap,
        })
    }

    pub fn witness(&self, node: NodeId, commitment: Digest) -> Result<Witness> {
        let mut index = self
            .leaves
            .iter()
            .position(|leaf| leaf.node == node)
            .ok_or(Error::RosterMismatch)?;
        if self.leaves[index].digest != leaf_digest(self.epoch, node, &commitment) {
            return Err(Error::Integrity);
        }
        let mut path = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling_index = if index % 2 == 0 { index + 1 } else { index - 1 };
            if sibling_index < level.len() {
                path.push(WitnessStep {
                    sibling: level[sibling_index],
                    sibling_on_left: sibling_index < index,
                });
            }
            index /= 2;
        }
        Ok(Witness {
            epoch: self.epoch,
            node,
            commitment,
            path,
        })
    }
}

pub fn verify_witness(witness: &Witness, expected_root: &Digest) -> bool {
    let mut value = leaf_digest(witness.epoch, witness.node, &witness.commitment);
    for step in &witness.path {
        value = if step.sibling_on_left {
            parent(&step.sibling, &value)
        } else {
            parent(&value, &step.sibling)
        };
    }
    &value == expected_root
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn membership_witness_binds_node_and_commitment() {
        let acc =
            EpochAccumulator::build(9, [0; 32], vec![(3, [3; 32]), (1, [1; 32]), (2, [2; 32])])
                .unwrap();
        let witness = acc.witness(2, [2; 32]).unwrap();
        assert!(verify_witness(&witness, &acc.root));
        let mut tampered = witness.clone();
        tampered.commitment[0] ^= 1;
        assert!(!verify_witness(&tampered, &acc.root));
    }
}
