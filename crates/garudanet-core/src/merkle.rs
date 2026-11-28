//! Allocation-free verification of hash-based certificates and committed
//! generation keys.
//!
//! The host reference is `backend/src/merkle.rs`, which also builds the
//! trees. A sensor only verifies: a certificate against the anchor of its
//! batch, where it would otherwise verify an ML-DSA-65 signature, and a
//! peer's advertised ML-KEM key against the commitment in that peer's
//! certificate, where it would otherwise verify an ML-DSA-44 signature. Both
//! checks are one Ascon-Hash256 call per level of the tree.
//!
//! Trees have a fixed height that the verifier knows, leaves and interior
//! nodes are hashed under different labels, and a proof must have exactly
//! one sibling per level.

use ascon_hash::{AsconHash256, Digest as _};

use crate::{DIGEST_BYTES, Digest, Error, JoinSignatures, ML_KEM_512_PUBLIC_KEY_BYTES, Result};

/// Largest tree height: 65,536 leaves.
pub const MAX_MERKLE_HEIGHT: u8 = 16;
/// Height and root.
pub const MERKLE_ANCHOR_BYTES: usize = 1 + DIGEST_BYTES;
/// First generation, height and root.
pub const KEY_COMMITMENT_BYTES: usize = 4 + 1 + DIGEST_BYTES;
/// The longest inclusion path of a committed key.
pub const MAX_KEY_PATH_BYTES: usize = MAX_MERKLE_HEIGHT as usize * DIGEST_BYTES;
/// Batch number, anchor and the length prefix of the signature.
const SIGNED_ANCHOR_FIXED_BYTES: usize = 4 + MERKLE_ANCHOR_BYTES + 2;

const LEAF_LABEL: &[u8] = b"EPICWSN-v1/merkle-leaf";
const NODE_LABEL: &[u8] = b"EPICWSN-v1/merkle-node";
const VOID_LABEL: &[u8] = b"EPICWSN-v1/merkle-void";
const KEY_LABEL: &[u8] = b"EPICWSN-v1/mask-key-leaf";
const ANCHOR_LABEL: &[u8] = b"EPICWSN-v1/merkle-anchor";
pub(crate) const COMMITMENT_LABEL: &[u8] = b"EPICWSN-v1/mask-key-commitment";

fn valid_height(height: u8) -> bool {
    (1..=MAX_MERKLE_HEIGHT).contains(&height)
}

/// Digest of a leaf whose content is the concatenation of `parts`.
pub fn merkle_leaf(parts: &[&[u8]]) -> Digest {
    let mut hasher = AsconHash256::new();
    hasher.update(LEAF_LABEL);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The root that `leaf` at position `index` reaches along `path`, one
/// 32-byte sibling per level from the leaves up. `None` if the path is not a
/// whole number of siblings, is higher than [`MAX_MERKLE_HEIGHT`], or the
/// index does not fit the height.
pub fn merkle_root_from_path(leaf: &Digest, index: u32, path: &[u8]) -> Option<Digest> {
    if path.len() % DIGEST_BYTES != 0 || path.len() > MAX_KEY_PATH_BYTES {
        return None;
    }
    let height = path.len() / DIGEST_BYTES;
    if u64::from(index) >> height != 0 {
        return None;
    }
    let mut current = *leaf;
    for (level, sibling) in path.chunks_exact(DIGEST_BYTES).enumerate() {
        let mut hasher = AsconHash256::new();
        hasher.update(NODE_LABEL);
        if (index >> level) & 1 == 0 {
            hasher.update(current);
            hasher.update(sibling);
        } else {
            hasher.update(sibling);
            hasher.update(current);
        }
        current = hasher.finalize().into();
    }
    Some(current)
}

/// What a device holds in place of the provisioning authority's ML-DSA key:
/// the root of a batch of certificates and the height of its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleAnchor {
    pub height: u8,
    pub root: Digest,
}

impl MerkleAnchor {
    pub fn parse(input: &[u8]) -> Result<Self> {
        if input.len() != MERKLE_ANCHOR_BYTES || !valid_height(input[0]) {
            return Err(Error::Malformed);
        }
        let mut root = [0u8; DIGEST_BYTES];
        root.copy_from_slice(&input[1..]);
        Ok(Self {
            height: input[0],
            root,
        })
    }

    pub fn encode(&self) -> [u8; MERKLE_ANCHOR_BYTES] {
        let mut out = [0u8; MERKLE_ANCHOR_BYTES];
        out[0] = self.height;
        out[1..].copy_from_slice(&self.root);
        out
    }

    /// Length of the proof in a certificate of this batch: the position of
    /// the leaf, two bytes, and one sibling per level.
    pub const fn proof_len(&self) -> usize {
        2 + self.height as usize * DIGEST_BYTES
    }

    /// Checks that the content `parts` is a leaf of this batch at the
    /// position `proof` names.
    pub fn verify(&self, parts: &[&[u8]], proof: &[u8]) -> Result<()> {
        if !valid_height(self.height) || proof.len() != self.proof_len() {
            return Err(Error::Authentication);
        }
        let index = u32::from(u16::from_le_bytes([proof[0], proof[1]]));
        if merkle_root_from_path(&merkle_leaf(parts), index, &proof[2..]) == Some(self.root) {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}

impl MerkleAnchor {
    /// The anchor of the aligned subtree of `cluster_height` that holds the
    /// leaf with content `parts`, whose `proof` under this anchor is
    /// verified first. A device whose batch was laid out by cluster derives
    /// the anchor of its cluster from its own certificate this way. Under
    /// it a peer's certificate needs `cluster_height` siblings, and a
    /// certificate of another cluster of the batch does not verify.
    ///
    /// `cluster_height` is the device's configuration and is trusted as
    /// the anchor is: nothing in a certificate or a proof states it, and a
    /// height larger than the one the batch was laid out with yields an
    /// anchor that spans several clusters.
    pub fn cluster_anchor(
        &self,
        parts: &[&[u8]],
        proof: &[u8],
        cluster_height: u8,
    ) -> Result<MerkleAnchor> {
        if !valid_height(cluster_height) || cluster_height >= self.height {
            return Err(Error::InvalidConfiguration);
        }
        self.verify(parts, proof)?;
        let index = u32::from(u16::from_le_bytes([proof[0], proof[1]]));
        let lower = &proof[2..2 + cluster_height as usize * DIGEST_BYTES];
        let root = merkle_root_from_path(
            &merkle_leaf(parts),
            index & ((1 << cluster_height) - 1),
            lower,
        )
        .ok_or(Error::Authentication)?;
        Ok(MerkleAnchor {
            height: cluster_height,
            root,
        })
    }
}

/// The root of a tree of fixed height from its leaves, taken one at a time
/// in order, in memory proportional to the height. The leaves that are not
/// given are void. A device that receives every certificate of its cluster
/// recomputes the cluster's root with it, compares the result with its
/// cluster anchor, and needs no proof for any certificate.
pub struct SubtreeRoot {
    height: u8,
    count: u32,
    /// The root of the completed subtree waiting at each level.
    pending: [Digest; MAX_MERKLE_HEIGHT as usize + 1],
}

fn node(left: &Digest, right: &Digest) -> Digest {
    let mut hasher = AsconHash256::new();
    hasher.update(NODE_LABEL);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

impl SubtreeRoot {
    pub fn new(height: u8) -> Result<Self> {
        if !valid_height(height) {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            height,
            count: 0,
            pending: [[0; DIGEST_BYTES]; MAX_MERKLE_HEIGHT as usize + 1],
        })
    }

    /// Adds the next leaf. Refused once the tree is full.
    pub fn push(&mut self, leaf: &Digest) -> Result<()> {
        if u64::from(self.count) >> self.height != 0 {
            return Err(Error::Capacity);
        }
        let mut current = *leaf;
        let mut level = 0;
        let mut position = self.count;
        while position & 1 == 1 {
            current = node(&self.pending[level], &current);
            level += 1;
            position >>= 1;
        }
        self.pending[level] = current;
        self.count += 1;
        Ok(())
    }

    /// The root, with every leaf not given void.
    pub fn finish(&self) -> Digest {
        let mut void: Digest = AsconHash256::new()
            .chain_update(VOID_LABEL)
            .finalize()
            .into();
        let mut current: Option<Digest> = None;
        for level in 0..self.height as usize {
            let waiting = (self.count >> level) & 1 == 1;
            current = match (waiting, current) {
                (true, Some(right)) => Some(node(&self.pending[level], &right)),
                (true, None) => Some(node(&self.pending[level], &void)),
                (false, Some(left)) => Some(node(&left, &void)),
                (false, None) => None,
            };
            void = node(&void, &void);
        }
        match current {
            Some(root) => root,
            // Nothing was given, or the tree is full.
            None if self.count == 0 => void,
            None => self.pending[self.height as usize],
        }
    }
}

/// A sensor's commitment, carried in its certificate, to the ML-KEM keys it
/// advertises in `2^height` consecutive mask-key generations starting at
/// `first_generation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCommitment {
    pub first_generation: u32,
    pub height: u8,
    pub root: Digest,
}

impl KeyCommitment {
    pub fn parse(input: &[u8]) -> Result<Self> {
        if input.len() != KEY_COMMITMENT_BYTES || !valid_height(input[4]) {
            return Err(Error::Malformed);
        }
        let mut root = [0u8; DIGEST_BYTES];
        root.copy_from_slice(&input[5..]);
        Ok(Self {
            first_generation: u32::from_le_bytes([input[0], input[1], input[2], input[3]]),
            height: input[4],
            root,
        })
    }

    pub fn encode(&self) -> [u8; KEY_COMMITMENT_BYTES] {
        let mut out = [0u8; KEY_COMMITMENT_BYTES];
        out[..4].copy_from_slice(&self.first_generation.to_le_bytes());
        out[4] = self.height;
        out[5..].copy_from_slice(&self.root);
        out
    }

    /// Length of the path that accompanies an advertised key.
    pub const fn path_len(&self) -> usize {
        self.height as usize * DIGEST_BYTES
    }

    /// Position of `generation` among the committed keys, if it is one.
    pub fn index_of(&self, generation: u32) -> Option<u32> {
        let index = generation.checked_sub(self.first_generation)?;
        if valid_height(self.height) && u64::from(index) >> self.height == 0 {
            Some(index)
        } else {
            None
        }
    }

    /// Whether `public_key` is the key sensor `node` committed to for
    /// `generation`. The sensor and the generation are part of the leaf.
    pub fn verify(
        &self,
        node: u16,
        generation: u32,
        public_key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES],
        path: &[u8],
    ) -> bool {
        let Some(index) = self.index_of(generation) else {
            return false;
        };
        let leaf = merkle_leaf(&[
            KEY_LABEL,
            &node.to_le_bytes(),
            &generation.to_le_bytes(),
            public_key,
        ]);
        path.len() == self.path_len()
            && merkle_root_from_path(&leaf, index, path) == Some(self.root)
    }
}

/// Verifies the announcement of a later batch, signed by the provisioning
/// authority with ML-DSA-65, and returns its batch number and anchor. A
/// device does this once per batch and then accepts that batch's
/// certificates by their proofs.
pub fn verify_signed_anchor<S: JoinSignatures>(
    authority_key: &[u8],
    signed: &[u8],
    signatures: &mut S,
) -> Result<(u32, MerkleAnchor)> {
    if signed.len() < SIGNED_ANCHOR_FIXED_BYTES {
        return Err(Error::Malformed);
    }
    let (fixed, signature) = signed.split_at(SIGNED_ANCHOR_FIXED_BYTES);
    let declared = usize::from(u16::from_le_bytes([
        fixed[SIGNED_ANCHOR_FIXED_BYTES - 2],
        fixed[SIGNED_ANCHOR_FIXED_BYTES - 1],
    ]));
    if signature.len() != declared {
        return Err(Error::Malformed);
    }
    let anchor = MerkleAnchor::parse(&fixed[4..4 + MERKLE_ANCHOR_BYTES])?;
    signatures
        .verify(
            authority_key,
            &[ANCHOR_LABEL, &fixed[..4 + MERKLE_ANCHOR_BYTES]],
            signature,
        )
        .map_err(|_| Error::Authentication)?;
    Ok((
        u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]),
        anchor,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The labels are written out in these tests as literal bytes, so that
    /// a label changed in the module is noticed.
    fn node(left: &Digest, right: &Digest) -> Digest {
        let mut hasher = AsconHash256::new();
        hasher.update(b"EPICWSN-v1/merkle-node");
        hasher.update(left);
        hasher.update(right);
        hasher.finalize().into()
    }

    /// A tree of height two over four leaves, and the path of each.
    fn tree(leaves: &[Digest; 4]) -> (Digest, [[u8; 64]; 4]) {
        let left = node(&leaves[0], &leaves[1]);
        let right = node(&leaves[2], &leaves[3]);
        let mut paths = [[0u8; 64]; 4];
        for (index, path) in paths.iter_mut().enumerate() {
            path[..32].copy_from_slice(&leaves[index ^ 1]);
            path[32..].copy_from_slice(if index < 2 { &right } else { &left });
        }
        (node(&left, &right), paths)
    }

    #[test]
    fn a_leaf_reaches_the_root_from_its_own_position_only() {
        let leaves = [0u8, 1, 2, 3].map(|i| merkle_leaf(&[&[i]]));
        let (root, paths) = tree(&leaves);
        for index in 0..4u32 {
            let leaf = &leaves[index as usize];
            let path = &paths[index as usize];
            assert_eq!(merkle_root_from_path(leaf, index, path), Some(root));
            for other in (0..4).filter(|other| *other != index) {
                assert_ne!(merkle_root_from_path(leaf, other, path), Some(root));
            }
            assert_eq!(merkle_root_from_path(leaf, index, &path[..63]), None);
            assert_eq!(merkle_root_from_path(leaf, 4, path), None);
        }
        assert_eq!(merkle_root_from_path(&leaves[0], 0, &[0u8; 17 * 32]), None);
    }

    #[test]
    fn an_anchor_accepts_its_leaves_and_a_proof_of_its_own_height() {
        let contents: [&[u8]; 4] = [b"one", b"two", b"three", b"four"];
        let leaves = contents.map(|content| merkle_leaf(&[content]));
        let (root, paths) = tree(&leaves);
        let anchor = MerkleAnchor { height: 2, root };
        assert_eq!(anchor.proof_len(), 66);
        assert_eq!(MerkleAnchor::parse(&anchor.encode()).unwrap(), anchor);
        for (index, content) in contents.iter().enumerate() {
            let mut proof = [0u8; 66];
            proof[0] = index as u8;
            proof[2..].copy_from_slice(&paths[index]);
            anchor.verify(&[content], &proof).unwrap();
            // The content may arrive in parts.
            anchor
                .verify(&[&content[..1], &content[1..]], &proof)
                .unwrap();
            assert_eq!(
                anchor.verify(&[b"five"], &proof),
                Err(Error::Authentication)
            );
            for at in 0..proof.len() {
                let mut changed = proof;
                changed[at] ^= 0x10;
                assert_eq!(
                    anchor.verify(&[content], &changed),
                    Err(Error::Authentication),
                    "byte {at}"
                );
            }
            assert!(anchor.verify(&[content], &proof[..34]).is_err());
            let taller = MerkleAnchor { height: 3, root };
            assert!(taller.verify(&[content], &proof).is_err());
        }
        // An interior node is not a leaf: its children as content, with the
        // upper half of a path, are refused for their length and their label.
        let mut content = [0u8; 64];
        content[..32].copy_from_slice(&leaves[0]);
        content[32..].copy_from_slice(&leaves[1]);
        let mut short = [0u8; 34];
        short[2..].copy_from_slice(&paths[0][32..]);
        assert!(anchor.verify(&[&content], &short).is_err());
        let mut whole = [0u8; 66];
        whole[2..].copy_from_slice(&paths[0]);
        assert!(anchor.verify(&[&content], &whole).is_err());
    }

    #[test]
    fn anchors_and_commitments_bound_their_height() {
        let mut anchor = [0u8; MERKLE_ANCHOR_BYTES];
        for (height, accepted) in [(0u8, false), (1, true), (16, true), (17, false)] {
            anchor[0] = height;
            assert_eq!(MerkleAnchor::parse(&anchor).is_ok(), accepted);
            let mut commitment = [0u8; KEY_COMMITMENT_BYTES];
            commitment[4] = height;
            assert_eq!(KeyCommitment::parse(&commitment).is_ok(), accepted);
        }
        assert!(MerkleAnchor::parse(&anchor[..32]).is_err());
        assert!(KeyCommitment::parse(&[0u8; 36]).is_err());
        let void = MerkleAnchor {
            height: 0,
            root: merkle_leaf(&[b"m"]),
        };
        assert!(void.verify(&[b"m"], &[0, 0]).is_err());
    }

    #[test]
    fn a_commitment_accepts_a_key_for_its_sensor_and_generation_only() {
        let keys = [1u8, 2, 3, 4].map(|i| [i; ML_KEM_512_PUBLIC_KEY_BYTES]);
        let leaf = |node: u16, generation: u32, key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES]| {
            crate::hash(&[
                b"EPICWSN-v1/merkle-leaf",
                b"EPICWSN-v1/mask-key-leaf",
                &node.to_le_bytes(),
                &generation.to_le_bytes(),
                key,
            ])
        };
        let leaves = [0usize, 1, 2, 3].map(|i| leaf(9, 20 + i as u32, &keys[i]));
        let (root, paths) = tree(&leaves);
        let commitment = KeyCommitment {
            first_generation: 20,
            height: 2,
            root,
        };
        assert_eq!(
            KeyCommitment::parse(&commitment.encode()).unwrap(),
            commitment
        );
        assert_eq!(commitment.path_len(), 64);
        for index in 0..4usize {
            let generation = 20 + index as u32;
            assert!(commitment.verify(9, generation, &keys[index], &paths[index]));
            assert!(!commitment.verify(8, generation, &keys[index], &paths[index]));
            assert!(!commitment.verify(9, generation, &keys[index ^ 1], &paths[index]));
            assert!(!commitment.verify(9, generation ^ 1, &keys[index], &paths[index]));
            assert!(!commitment.verify(9, generation, &keys[index], &paths[index][..32]));
        }
        assert_eq!(commitment.index_of(19), None);
        assert_eq!(commitment.index_of(20), Some(0));
        assert_eq!(commitment.index_of(23), Some(3));
        assert_eq!(commitment.index_of(24), None);
        assert!(!commitment.verify(9, 19, &keys[0], &paths[0]));
        assert!(!commitment.verify(9, 24, &keys[0], &paths[0]));
        // A commitment of an impossible height, which no parser yields,
        // covers no generation and accepts no key.
        for height in [0u8, 17, 32, 33, 255] {
            let void = KeyCommitment {
                first_generation: 20,
                height,
                root: leaves[0],
            };
            assert_eq!(void.index_of(20), None, "height {height}");
            assert!(!void.verify(9, 20, &keys[0], &[]), "height {height}");
        }
    }

    #[test]
    fn a_leaf_is_hashed_under_its_label() {
        assert_eq!(
            merkle_leaf(&[b"ab", b"c"]),
            crate::hash(&[b"EPICWSN-v1/merkle-leaf", b"abc"])
        );
        assert_eq!(COMMITMENT_LABEL, b"EPICWSN-v1/mask-key-commitment");
        assert_eq!(ANCHOR_LABEL, b"EPICWSN-v1/merkle-anchor");
    }
}
