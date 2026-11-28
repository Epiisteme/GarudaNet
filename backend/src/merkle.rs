//! Hash-based certificates and key commitments over Ascon-Hash256.
//!
//! A sensor network is a closed world: the provisioning authority knows every
//! device before the network is deployed. It can therefore certify the
//! devices of a batch together, by hashing their certificates into one
//! Merkle tree, and give each device the root. A certificate is then
//! authenticated by an inclusion proof, 32 bytes per level of the tree, where
//! an ML-DSA-65 signature takes 3,309 bytes, and it is checked with one hash
//! per level and no lattice arithmetic.
//!
//! The same construction lets a sensor fix its ML-KEM keys for a run of
//! mask-key generations when it is provisioned. Its certificate carries the
//! root of a tree over those keys ([`KeyCommitment`]), and the key of a
//! generation is then advertised with an inclusion proof in place of an
//! ML-DSA-44 signature.
//!
//! Trees have a fixed height that the verifier knows, leaves and interior
//! nodes are hashed under different labels, and a proof must have exactly
//! one sibling per level, so an interior node cannot pass for a leaf and a
//! proof cannot be shortened or extended.
//!
//! What this module does not provide: a root is fixed when it is computed. A
//! device added later belongs to a later batch, whose root reaches the
//! devices in a [`SignedAnchor`], one ML-DSA-65 signature for the whole
//! batch.

use crate::{
    Digest, NodeId,
    crypto::hash,
    error::{Error, Result},
    join::{Cursor, DeviceCertificate, push_len16},
    protocol::{AttestationSigner, AttestationVerifier},
};

/// Largest tree height: 65,536 leaves, a proof of 512 bytes.
pub const MAX_HEIGHT: u8 = 16;
pub const DIGEST_BYTES: usize = 32;

const LEAF_LABEL: &[u8] = b"EPICWSN-v1/merkle-leaf";
const NODE_LABEL: &[u8] = b"EPICWSN-v1/merkle-node";
const EMPTY_LABEL: &[u8] = b"EPICWSN-v1/merkle-void";
const KEY_LABEL: &[u8] = b"EPICWSN-v1/mask-key-leaf";
const ANCHOR_LABEL: &[u8] = b"EPICWSN-v1/merkle-anchor";
/// Label under which a certificate binds its key commitment.
pub const COMMITMENT_LABEL: &[u8] = b"EPICWSN-v1/mask-key-commitment";

fn valid_height(height: u8) -> bool {
    (1..=MAX_HEIGHT).contains(&height)
}

/// Digest of a leaf whose content is the concatenation of `parts`.
pub fn leaf_digest(parts: &[&[u8]]) -> Digest {
    let mut input: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    input.push(LEAF_LABEL);
    input.extend_from_slice(parts);
    hash(&input)
}

fn node_digest(left: &Digest, right: &Digest) -> Digest {
    hash(&[NODE_LABEL, left, right])
}

/// Digest that fills the unused leaves of a tree. No leaf content hashes to
/// it, because leaves are hashed under another label.
pub fn empty_leaf() -> Digest {
    hash(&[EMPTY_LABEL])
}

/// The root that `leaf` at position `index` reaches along `path`, which holds
/// one 32-byte sibling per level from the leaves up. `None` if the path is
/// not a whole number of siblings, is higher than [`MAX_HEIGHT`], or the
/// index does not fit the height.
pub fn root_from_path(leaf: &Digest, index: u32, path: &[u8]) -> Option<Digest> {
    if path.len() % DIGEST_BYTES != 0 || path.len() > usize::from(MAX_HEIGHT) * DIGEST_BYTES {
        return None;
    }
    let height = path.len() / DIGEST_BYTES;
    if u64::from(index) >> height != 0 {
        return None;
    }
    let mut current = *leaf;
    for (level, sibling) in path.chunks_exact(DIGEST_BYTES).enumerate() {
        let sibling: &Digest = sibling.try_into().ok()?;
        current = if (index >> level) & 1 == 0 {
            node_digest(&current, sibling)
        } else {
            node_digest(sibling, &current)
        };
    }
    Some(current)
}

/// A complete binary tree of a fixed height, with every level kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleTree {
    /// `levels[0]` holds the `2^height` leaves and the last level the root.
    levels: Vec<Vec<Digest>>,
}

impl MerkleTree {
    /// Builds the tree of `height` over `leaves`, in order, and fills the
    /// remaining positions with [`empty_leaf`].
    pub fn build(height: u8, leaves: &[Digest]) -> Result<Self> {
        if !valid_height(height) {
            return Err(Error::InvalidConfig("tree height must be 1..=16"));
        }
        let width = 1usize << height;
        if leaves.is_empty() || leaves.len() > width {
            return Err(Error::InvalidConfig("leaf count does not fit the tree"));
        }
        let mut level = leaves.to_vec();
        level.resize(width, empty_leaf());
        let mut levels = Vec::with_capacity(usize::from(height) + 1);
        while level.len() > 1 {
            let next = level
                .chunks_exact(2)
                .map(|pair| node_digest(&pair[0], &pair[1]))
                .collect();
            levels.push(std::mem::replace(&mut level, next));
        }
        levels.push(level);
        Ok(Self { levels })
    }

    pub fn height(&self) -> u8 {
        (self.levels.len() - 1) as u8
    }

    pub fn root(&self) -> Digest {
        self.levels[self.levels.len() - 1][0]
    }

    /// The `2^height` leaves, padding included.
    pub fn leaves(&self) -> &[Digest] {
        &self.levels[0]
    }

    /// The siblings of leaf `index`, from the leaves up.
    pub fn path(&self, index: u32) -> Result<Vec<u8>> {
        let mut position = usize::try_from(index).map_err(|_| Error::RosterMismatch)?;
        if position >= self.levels[0].len() {
            return Err(Error::RosterMismatch);
        }
        let mut path = Vec::with_capacity(usize::from(self.height()) * DIGEST_BYTES);
        for level in &self.levels[..self.levels.len() - 1] {
            path.extend_from_slice(&level[position ^ 1]);
            position >>= 1;
        }
        Ok(path)
    }
}

/// What a device holds in place of the provisioning authority's ML-DSA key:
/// the root of a batch of certificates and the height of its tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleAnchor {
    pub height: u8,
    pub root: Digest,
}

impl MerkleAnchor {
    pub const ENCODED_BYTES: usize = 1 + DIGEST_BYTES;

    /// Length of the proof in a certificate of this batch: the position of
    /// the leaf and one sibling per level.
    pub const fn proof_len(&self) -> usize {
        2 + self.height as usize * DIGEST_BYTES
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut out = [0u8; Self::ENCODED_BYTES];
        out[0] = self.height;
        out[1..].copy_from_slice(&self.root);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let anchor = Self {
            height: cursor.u8()?,
            root: cursor.array()?,
        };
        cursor.finish()?;
        if !valid_height(anchor.height) {
            return Err(Error::InvalidFrame);
        }
        Ok(anchor)
    }
}

impl MerkleAnchor {
    /// The anchor of the aligned subtree of `cluster_height` that holds the
    /// leaf `message`, whose `proof` under this anchor is verified first.
    ///
    /// When the authority lays a batch out so that the devices of a cluster
    /// fill one such subtree ([`issue_clustered_certificates`]), a device
    /// derives the anchor of its cluster from its own certificate and
    /// proof. Under it a peer's certificate needs `cluster_height` siblings
    /// and not the whole path ([`cluster_proof`]), and a certificate of
    /// another cluster of the batch does not verify at all.
    ///
    /// `cluster_height` is the device's configuration and is trusted as
    /// the anchor is: nothing in a certificate or a proof states it. Any
    /// height below the tree's yields the anchor of a real aligned subtree,
    /// so a height larger than the one the batch was laid out with yields
    /// an anchor that spans several clusters and binds to none of them.
    pub fn cluster_anchor(
        &self,
        message: &[u8],
        proof: &[u8],
        cluster_height: u8,
    ) -> Option<MerkleAnchor> {
        if !valid_height(cluster_height)
            || cluster_height >= self.height
            || !self.verify(message, proof)
        {
            return None;
        }
        let index = u32::from(u16::from_le_bytes([proof[0], proof[1]]));
        let lower = &proof[2..2 + usize::from(cluster_height) * DIGEST_BYTES];
        Some(MerkleAnchor {
            height: cluster_height,
            root: root_from_path(
                &leaf_digest(&[message]),
                index & ((1 << cluster_height) - 1),
                lower,
            )?,
        })
    }
}

/// The proof of the same leaf under the anchor of its cluster: its position
/// within the subtree and the siblings inside it. `None` if `proof` is not a
/// proof of a tree higher than the cluster's.
pub fn cluster_proof(proof: &[u8], cluster_height: u8) -> Option<Vec<u8>> {
    let lower = usize::from(cluster_height) * DIGEST_BYTES;
    if !valid_height(cluster_height)
        || proof.len() < 2 + lower + DIGEST_BYTES
        || (proof.len() - 2) % DIGEST_BYTES != 0
        || proof.len() > 2 + usize::from(MAX_HEIGHT) * DIGEST_BYTES
    {
        return None;
    }
    let index = u16::from_le_bytes([proof[0], proof[1]]) & ((1u32 << cluster_height) - 1) as u16;
    let mut out = index.to_le_bytes().to_vec();
    out.extend_from_slice(&proof[2..2 + lower]);
    Some(out)
}

/// The leaf of a certificate: the leaf digest of what the authority
/// certifies.
pub fn certificate_leaf(certificate: &DeviceCertificate) -> Digest {
    leaf_digest(&[&certificate.signing_bytes()])
}

/// The root of the tree of `height` whose first leaves are `leaves`, the
/// rest void. A device that is given every certificate of its cluster
/// recomputes the cluster's root this way and needs no proof for any of
/// them.
pub fn subtree_root(height: u8, leaves: &[Digest]) -> Result<Digest> {
    if leaves.is_empty() {
        // Every leaf void.
        return Ok(MerkleTree::build(height, &[empty_leaf()])?.root());
    }
    Ok(MerkleTree::build(height, leaves)?.root())
}

/// An anchor stands where the authority's verifying key stands: `message`
/// is what the authority certified and `proof` is the position of its leaf,
/// two bytes, followed by the siblings.
impl AttestationVerifier for MerkleAnchor {
    fn verify(&self, message: &[u8], proof: &[u8]) -> bool {
        if !valid_height(self.height) || proof.len() != self.proof_len() {
            return false;
        }
        let index = u32::from(u16::from_le_bytes([proof[0], proof[1]]));
        root_from_path(&leaf_digest(&[message]), index, &proof[2..]) == Some(self.root)
    }
}

/// The anchors a device holds when its network was certified in more than
/// one batch: a certificate is accepted if its proof verifies against any
/// of them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MerkleAnchors(pub Vec<MerkleAnchor>);

impl AttestationVerifier for MerkleAnchors {
    fn verify(&self, message: &[u8], proof: &[u8]) -> bool {
        self.0.iter().any(|anchor| anchor.verify(message, proof))
    }
}

/// The path of leaf `index` computed from the leaves alone, as a device
/// that stores only the leaves of its key tree computes it: `2^height - 1`
/// hashes and no stored interior node.
pub fn path_from_leaves(height: u8, leaves: &[Digest], index: u32) -> Result<Vec<u8>> {
    MerkleTree::build(height, leaves)?.path(index)
}

/// Certifies a batch: hashes the certificates into a tree of `height`,
/// writes each one's inclusion proof where an authority signature would go,
/// and returns the anchor the devices are provisioned with. A batch names a
/// device once.
pub fn issue_merkle_certificates(
    height: u8,
    certificates: &mut [DeviceCertificate],
) -> Result<MerkleAnchor> {
    if !valid_height(height) {
        return Err(Error::InvalidConfig("tree height must be 1..=16"));
    }
    let mut seen = std::collections::BTreeSet::new();
    if certificates
        .iter()
        .any(|certificate| !seen.insert(certificate.device_id))
    {
        return Err(Error::DuplicateId);
    }
    let positions: Vec<u32> = (0..certificates.len() as u32).collect();
    certify(height, certificates.iter_mut().zip(positions).collect())
}

/// Certifies a batch laid out by cluster: the devices of each cluster, its
/// sensors and their gateway, fill one aligned subtree of `cluster_height`,
/// and unused positions are void. Every certificate receives its proof
/// under the batch's anchor, which is returned. A device derives the anchor
/// of its own cluster with [`MerkleAnchor::cluster_anchor`], from the same
/// `cluster_height`, which it must be provisioned with as it is with the
/// anchor.
///
/// A cluster names a device once. Two clusters may use the same device
/// identifier, as they must when each numbers its sensors from 1: under a
/// cluster's anchor the two certificates cannot be confused, because one
/// of them does not verify. Under the batch's anchor they can, as two such
/// certificates under one authority's signature can: a device that judges
/// by the batch's anchor does not tell clusters apart.
pub fn issue_clustered_certificates(
    height: u8,
    cluster_height: u8,
    clusters: &mut [Vec<DeviceCertificate>],
) -> Result<MerkleAnchor> {
    if !valid_height(height) || !valid_height(cluster_height) || cluster_height >= height {
        return Err(Error::InvalidConfig(
            "a cluster's subtree is lower than the batch's tree",
        ));
    }
    if clusters.len() > 1usize << (height - cluster_height)
        || clusters
            .iter()
            .any(|cluster| cluster.is_empty() || cluster.len() > 1usize << cluster_height)
    {
        return Err(Error::InvalidConfig("clusters do not fit the tree"));
    }
    for cluster in clusters.iter() {
        let mut seen = std::collections::BTreeSet::new();
        if cluster
            .iter()
            .any(|certificate| !seen.insert(certificate.device_id))
        {
            return Err(Error::DuplicateId);
        }
    }
    let mut positioned = Vec::new();
    for (cluster, certificates) in clusters.iter_mut().enumerate() {
        for (place, certificate) in certificates.iter_mut().enumerate() {
            positioned.push((
                certificate,
                ((cluster as u32) << cluster_height) | place as u32,
            ));
        }
    }
    certify(height, positioned)
}

/// Hashes certificates into a tree at the given positions, with void leaves
/// between and after them.
fn certify(
    height: u8,
    mut certificates: Vec<(&mut DeviceCertificate, u32)>,
) -> Result<MerkleAnchor> {
    let certificates_len = certificates.len();
    let last = certificates
        .iter()
        .map(|(_, position)| *position as usize)
        .max()
        .unwrap_or(0);
    // A root is fixed once computed, so a leaf that no device will accept
    // would cost a new batch: a commitment on a certificate that is not a
    // sensor's, or one of an impossible height, is refused here.
    if certificates.iter().any(|(certificate, _)| {
        certificate.key_commitment.is_some_and(|commitment| {
            certificate.role != crate::join::DeviceRole::Sensor || !valid_height(commitment.height)
        })
    }) {
        return Err(Error::InvalidConfig(
            "only a sensor commits keys, in a tree of height 1..=16",
        ));
    }
    // The tree refuses more leaves than `2^height`, at most 65,536, so a
    // position fits the two bytes a proof gives it.
    if certificates_len == 0 || !valid_height(height) || last >= 1usize << height {
        return Err(Error::InvalidConfig("leaf count does not fit the tree"));
    }
    let mut leaves = vec![empty_leaf(); last + 1];
    for (certificate, position) in &certificates {
        leaves[*position as usize] = certificate_leaf(certificate);
    }
    let tree = MerkleTree::build(height, &leaves)?;
    for (certificate, position) in certificates.iter_mut() {
        let mut proof = (*position as u16).to_le_bytes().to_vec();
        proof.extend_from_slice(&tree.path(*position)?);
        certificate.pa_signature = proof;
    }
    Ok(MerkleAnchor {
        height,
        root: tree.root(),
    })
}

/// The anchor of a later batch, signed by the provisioning authority with
/// ML-DSA-65. A device that verifies it can add the anchor to those it
/// holds ([`MerkleAnchors`]) and then accepts the certificates of that
/// batch by their proofs.
///
/// The batch number names the batch and nothing more. This module does not
/// order batches, retire one, or say how many anchors a device keeps: a
/// signed anchor stays a valid statement of the authority, and a batch is
/// withdrawn by removing its anchor from the devices and by the validity
/// windows of its certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAnchor {
    pub batch: u32,
    pub anchor: MerkleAnchor,
    pub signature: Vec<u8>,
}

impl SignedAnchor {
    pub fn signing_bytes(batch: u32, anchor: &MerkleAnchor) -> Vec<u8> {
        let mut out = ANCHOR_LABEL.to_vec();
        out.extend_from_slice(&batch.to_le_bytes());
        out.extend_from_slice(&anchor.encode());
        out
    }

    pub fn sign(batch: u32, anchor: MerkleAnchor, authority: &impl AttestationSigner) -> Self {
        Self {
            batch,
            anchor,
            signature: authority.sign(&Self::signing_bytes(batch, &anchor)),
        }
    }

    pub fn verify(&self, authority: &impl AttestationVerifier) -> Result<MerkleAnchor> {
        if valid_height(self.anchor.height)
            && authority.verify(
                &Self::signing_bytes(self.batch, &self.anchor),
                &self.signature,
            )
        {
            Ok(self.anchor)
        } else {
            Err(Error::Authentication)
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.batch.to_le_bytes().to_vec();
        out.extend_from_slice(&self.anchor.encode());
        push_len16(&mut out, &self.signature)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let batch = cursor.u32()?;
        let anchor = MerkleAnchor::decode(cursor.take(MerkleAnchor::ENCODED_BYTES)?)?;
        let signature = cursor.len16()?;
        cursor.finish()?;
        Ok(Self {
            batch,
            anchor,
            signature,
        })
    }
}

/// A sensor's commitment, carried in its certificate, to the ML-KEM keys it
/// will advertise in `2^height` consecutive mask-key generations starting at
/// `first_generation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCommitment {
    pub first_generation: u32,
    pub height: u8,
    pub root: Digest,
}

impl KeyCommitment {
    pub const ENCODED_BYTES: usize = 4 + 1 + DIGEST_BYTES;

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut out = [0u8; Self::ENCODED_BYTES];
        out[..4].copy_from_slice(&self.first_generation.to_le_bytes());
        out[4] = self.height;
        out[5..].copy_from_slice(&self.root);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let commitment = Self {
            first_generation: cursor.u32()?,
            height: cursor.u8()?,
            root: cursor.array()?,
        };
        cursor.finish()?;
        if !valid_height(commitment.height) {
            return Err(Error::InvalidFrame);
        }
        Ok(commitment)
    }

    /// Length of the path that accompanies an advertised key.
    pub const fn path_len(&self) -> usize {
        self.height as usize * DIGEST_BYTES
    }

    /// Position of `generation` among the committed keys, if it is one of
    /// them.
    pub fn index_of(&self, generation: u32) -> Option<u32> {
        let index = generation.checked_sub(self.first_generation)?;
        (valid_height(self.height) && u64::from(index) >> self.height == 0).then_some(index)
    }

    /// The leaf of sensor `node` for `generation`. The sensor and the
    /// generation are part of the leaf, so a key proves nothing for another
    /// sensor or another generation.
    pub fn key_leaf(node: NodeId, generation: u32, public_key: &[u8]) -> Digest {
        leaf_digest(&[
            KEY_LABEL,
            &node.to_le_bytes(),
            &generation.to_le_bytes(),
            public_key,
        ])
    }

    /// Whether `public_key` is the key this sensor committed to for
    /// `generation`.
    pub fn verify(&self, node: NodeId, generation: u32, public_key: &[u8], path: &[u8]) -> bool {
        let Some(index) = self.index_of(generation) else {
            return false;
        };
        path.len() == self.path_len()
            && root_from_path(&Self::key_leaf(node, generation, public_key), index, path)
                == Some(self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::join::DeviceRole;
    use std::collections::BTreeSet;

    fn leaves(count: usize) -> Vec<Digest> {
        (0..count)
            .map(|i| leaf_digest(&[&(i as u32).to_le_bytes()]))
            .collect()
    }

    fn certificate(id: NodeId) -> DeviceCertificate {
        DeviceCertificate {
            device_id: id,
            role: DeviceRole::Sensor,
            verifying_key: vec![id as u8; 48],
            valid_from: 0,
            valid_until: 100,
            pa_signature: Vec::new(),
            key_commitment: None,
        }
    }

    #[test]
    fn every_leaf_reaches_the_root_and_only_from_its_own_position() {
        for (height, count) in [(1u8, 1usize), (1, 2), (3, 5), (4, 16), (6, 37)] {
            let leaves = leaves(count);
            let tree = MerkleTree::build(height, &leaves).unwrap();
            assert_eq!(tree.height(), height);
            for (index, leaf) in leaves.iter().enumerate() {
                let path = tree.path(index as u32).unwrap();
                assert_eq!(path.len(), usize::from(height) * 32);
                assert_eq!(root_from_path(leaf, index as u32, &path), Some(tree.root()));
                for other in 0..1u32 << height {
                    if other as usize != index {
                        assert_ne!(root_from_path(leaf, other, &path), Some(tree.root()));
                    }
                }
            }
        }
    }

    #[test]
    fn a_tree_of_two_leaves_is_the_hash_of_its_leaves() {
        let leaves = leaves(2);
        let tree = MerkleTree::build(1, &leaves).unwrap();
        assert_eq!(tree.root(), hash(&[NODE_LABEL, &leaves[0], &leaves[1]]));
        let alone = MerkleTree::build(1, &leaves[..1]).unwrap();
        assert_eq!(
            alone.root(),
            hash(&[NODE_LABEL, &leaves[0], &hash(&[EMPTY_LABEL])])
        );
    }

    /// The construction, written out with its labels as literal bytes, so
    /// that a label changed in the module, or in the module and the core
    /// alike, is noticed here.
    #[test]
    fn the_tree_is_built_from_these_labels() {
        let leaf = |content: &[u8]| hash(&[b"EPICWSN-v1/merkle-leaf", content]);
        let node = |l: &Digest, r: &Digest| hash(&[b"EPICWSN-v1/merkle-node", l, r]);
        let void = hash(&[b"EPICWSN-v1/merkle-void"]);
        assert_eq!(leaf_digest(&[b"ab", b"c"]), leaf(b"abc"));
        assert_eq!(empty_leaf(), void);
        assert_ne!(void, leaf(b""));
        let tree = MerkleTree::build(2, &[leaf(b"one"), leaf(b"two"), leaf(b"three")]).unwrap();
        let expected = node(
            &node(&leaf(b"one"), &leaf(b"two")),
            &node(&leaf(b"three"), &void),
        );
        assert_eq!(tree.root(), expected);
        // A certificate's leaf is the leaf of its signing bytes, and those
        // end with the labelled commitment.
        let mut with = certificate(3);
        let plain = with.signing_bytes();
        let commitment = KeyCommitment {
            first_generation: 0x0403_0201,
            height: 5,
            root: [0xaa; 32],
        };
        with.key_commitment = Some(commitment);
        let mut expected = plain.clone();
        expected.extend_from_slice(b"EPICWSN-v1/mask-key-commitment");
        expected.extend_from_slice(&[1, 2, 3, 4, 5]);
        expected.extend_from_slice(&[0xaa; 32]);
        assert_eq!(with.signing_bytes(), expected);
        assert!(plain.starts_with(b"EPICWSN-v1/device-certificate"));
        let mut batch = vec![with.clone()];
        let anchor = issue_merkle_certificates(1, &mut batch).unwrap();
        assert_eq!(anchor.root, node(&leaf(&expected), &void));
        // A committed key's leaf.
        assert_eq!(
            KeyCommitment::key_leaf(0x0102, 0x0a0b_0c0d, b"key"),
            hash(&[
                b"EPICWSN-v1/merkle-leaf",
                b"EPICWSN-v1/mask-key-leaf",
                &[0x02, 0x01],
                &[0x0d, 0x0c, 0x0b, 0x0a],
                b"key"
            ])
        );
        // A signed anchor's message.
        let mut message = b"EPICWSN-v1/merkle-anchor".to_vec();
        message.extend_from_slice(&[7, 0, 0, 0, 9]);
        message.extend_from_slice(&[0x55; 32]);
        assert_eq!(
            SignedAnchor::signing_bytes(
                7,
                &MerkleAnchor {
                    height: 9,
                    root: [0x55; 32]
                }
            ),
            message
        );
    }

    #[test]
    fn heights_and_leaf_counts_are_bounded() {
        let one = leaves(1);
        assert!(MerkleTree::build(0, &one).is_err());
        assert!(MerkleTree::build(17, &one).is_err());
        assert!(MerkleTree::build(2, &[]).is_err());
        assert!(MerkleTree::build(2, &leaves(5)).is_err());
        assert!(MerkleTree::build(2, &leaves(4)).is_ok());
        assert!(MerkleTree::build(2, &one).unwrap().path(4).is_err());
    }

    #[test]
    fn a_path_must_be_whole_and_fit_its_index() {
        let leaves = leaves(4);
        let tree = MerkleTree::build(2, &leaves).unwrap();
        let path = tree.path(1).unwrap();
        assert_eq!(root_from_path(&leaves[1], 1, &path[..63]), None);
        assert_eq!(root_from_path(&leaves[1], 4, &path), None);
        assert_eq!(root_from_path(&leaves[1], 1, &[0u8; 17 * 32]), None);
        // The empty path is the tree of one leaf; no anchor has that height.
        assert_eq!(root_from_path(&leaves[1], 0, &[]), Some(leaves[1]));
        assert_eq!(root_from_path(&leaves[1], 1, &[]), None);
    }

    /// An interior node is not a leaf: its children, offered as the content
    /// of a leaf one level up, do not reach the root.
    #[test]
    fn an_interior_node_does_not_pass_for_a_leaf() {
        let leaves = leaves(4);
        let tree = MerkleTree::build(2, &leaves).unwrap();
        let interior = node_digest(&leaves[0], &leaves[1]);
        let upper = tree.path(0).unwrap()[32..].to_vec();
        // The interior node itself, with the upper half of a real path, does
        // reach the root: that is why a proof must have the anchor's height.
        assert_eq!(root_from_path(&interior, 0, &upper), Some(tree.root()));
        let anchor = MerkleAnchor {
            height: 2,
            root: tree.root(),
        };
        let mut short = vec![0u8, 0];
        short.extend_from_slice(&upper);
        let mut content = leaves[0].to_vec();
        content.extend_from_slice(&leaves[1]);
        assert!(!anchor.verify(&content, &short));
        // Nor with a path of the right length.
        let mut full = vec![0u8, 0];
        full.extend_from_slice(&tree.path(0).unwrap());
        assert!(!anchor.verify(&content, &full));
    }

    #[test]
    fn a_batch_of_certificates_verifies_against_its_anchor() {
        let mut batch: Vec<DeviceCertificate> = (1..=5).map(certificate).collect();
        let anchor = issue_merkle_certificates(3, &mut batch).unwrap();
        for certificate in &batch {
            assert_eq!(certificate.pa_signature.len(), anchor.proof_len());
            assert_eq!(certificate.pa_signature.len(), 2 + 3 * 32);
            certificate
                .verify(DeviceRole::Sensor, 5, &BTreeSet::new(), &anchor)
                .unwrap();
            let wire = certificate.encode().unwrap();
            assert_eq!(&DeviceCertificate::decode(&wire).unwrap(), certificate);
        }
        // Validity, role and revocation are judged as for a signed one.
        assert!(
            batch[0]
                .verify(DeviceRole::Sensor, 101, &BTreeSet::new(), &anchor)
                .is_err()
        );
        assert!(
            batch[0]
                .verify(DeviceRole::Gateway, 5, &BTreeSet::new(), &anchor)
                .is_err()
        );
        assert!(
            batch[0]
                .verify(DeviceRole::Sensor, 5, &BTreeSet::from([1]), &anchor)
                .is_err()
        );
    }

    #[test]
    fn a_changed_certificate_or_proof_is_refused() {
        let mut batch: Vec<DeviceCertificate> = (1..=4).map(certificate).collect();
        let anchor = issue_merkle_certificates(2, &mut batch).unwrap();
        let verify = |certificate: &DeviceCertificate| {
            certificate.verify(DeviceRole::Sensor, 5, &BTreeSet::new(), &anchor)
        };
        let good = batch[2].clone();
        verify(&good).unwrap();

        let mut changed = good.clone();
        changed.verifying_key[0] ^= 1;
        assert_eq!(verify(&changed), Err(Error::Authentication));
        let mut changed = good.clone();
        changed.device_id = 9;
        assert_eq!(verify(&changed), Err(Error::Authentication));
        let mut changed = good.clone();
        changed.valid_until += 1;
        assert_eq!(verify(&changed), Err(Error::Authentication));
        // Another device's proof.
        let mut changed = good.clone();
        changed.pa_signature = batch[1].pa_signature.clone();
        assert_eq!(verify(&changed), Err(Error::Authentication));
        // Every byte of the proof matters, and so does its length.
        for at in 0..good.pa_signature.len() {
            let mut changed = good.clone();
            changed.pa_signature[at] ^= 0x80;
            assert_eq!(verify(&changed), Err(Error::Authentication), "byte {at}");
        }
        let mut changed = good.clone();
        changed.pa_signature.truncate(good.pa_signature.len() - 32);
        assert_eq!(verify(&changed), Err(Error::Authentication));
        let mut changed = good.clone();
        changed.pa_signature.extend_from_slice(&[0u8; 32]);
        assert_eq!(verify(&changed), Err(Error::Authentication));
        // The anchor of another batch.
        let mut other: Vec<DeviceCertificate> = (1..=4).map(certificate).collect();
        other[3].valid_until = 7;
        let other_anchor = issue_merkle_certificates(2, &mut other).unwrap();
        assert!(
            good.verify(DeviceRole::Sensor, 5, &BTreeSet::new(), &other_anchor)
                .is_err()
        );
        // The same root at another height.
        let taller = MerkleAnchor {
            height: 3,
            root: anchor.root,
        };
        assert!(
            good.verify(DeviceRole::Sensor, 5, &BTreeSet::new(), &taller)
                .is_err()
        );
    }

    #[test]
    fn a_batch_names_a_device_once() {
        let mut batch = vec![certificate(1), certificate(2), certificate(1)];
        assert_eq!(
            issue_merkle_certificates(2, &mut batch),
            Err(Error::DuplicateId)
        );
        let mut batch: Vec<DeviceCertificate> = (1..=5).map(certificate).collect();
        assert!(issue_merkle_certificates(2, &mut batch).is_err());
    }

    #[test]
    fn anchors_round_trip_and_bound_their_height() {
        let anchor = MerkleAnchor {
            height: 10,
            root: [7; 32],
        };
        assert_eq!(anchor.proof_len(), 322);
        assert_eq!(MerkleAnchor::decode(&anchor.encode()).unwrap(), anchor);
        let mut wire = anchor.encode();
        wire[0] = 0;
        assert!(MerkleAnchor::decode(&wire).is_err());
        wire[0] = 17;
        assert!(MerkleAnchor::decode(&wire).is_err());
        assert!(MerkleAnchor::decode(&wire[..32]).is_err());
        // An anchor of an impossible height accepts nothing.
        let void = MerkleAnchor {
            height: 0,
            root: leaf_digest(&[b"m"]),
        };
        assert!(!void.verify(b"m", &[0, 0]));
    }

    struct Keyed(u8);
    impl AttestationSigner for Keyed {
        fn sign(&self, message: &[u8]) -> Vec<u8> {
            hash(&[b"test-signature", &[self.0], message]).to_vec()
        }
    }
    impl AttestationVerifier for Keyed {
        fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            signature == self.sign(message)
        }
    }

    #[test]
    fn a_signed_anchor_is_bound_to_its_batch_and_its_authority() {
        let anchor = MerkleAnchor {
            height: 4,
            root: [3; 32],
        };
        let signed = SignedAnchor::sign(7, anchor, &Keyed(1));
        assert_eq!(signed.verify(&Keyed(1)).unwrap(), anchor);
        assert_eq!(signed.verify(&Keyed(2)), Err(Error::Authentication));
        let wire = signed.encode().unwrap();
        assert_eq!(wire.len(), 4 + 33 + 2 + 32);
        assert_eq!(SignedAnchor::decode(&wire).unwrap(), signed);
        for change in [
            |s: &mut SignedAnchor| s.batch += 1,
            |s: &mut SignedAnchor| s.anchor.height += 1,
            |s: &mut SignedAnchor| s.anchor.root[31] ^= 1,
            |s: &mut SignedAnchor| s.signature[0] ^= 1,
        ] {
            let mut changed = signed.clone();
            change(&mut changed);
            assert_eq!(changed.verify(&Keyed(1)), Err(Error::Authentication));
        }
        assert!(SignedAnchor::decode(&wire[..wire.len() - 1]).is_err());
        let mut longer = wire.clone();
        longer.push(0);
        assert!(SignedAnchor::decode(&longer).is_err());
        // An anchor of an impossible height is refused although the
        // authority signed it, when it is verified and when it is decoded.
        for height in [0u8, 17] {
            let void = MerkleAnchor {
                height,
                root: [3; 32],
            };
            let signed = SignedAnchor::sign(7, void, &Keyed(1));
            assert_eq!(signed.verify(&Keyed(1)), Err(Error::Authentication));
            assert!(SignedAnchor::decode(&signed.encode().unwrap()).is_err());
        }
    }

    /// The issuer refuses what no device would accept, before the root is
    /// fixed, and a certificate that carries such a commitment is refused
    /// when it is verified.
    #[test]
    fn a_batch_is_not_issued_over_a_commitment_nobody_accepts() {
        for (role, height) in [
            (DeviceRole::Sensor, 0u8),
            (DeviceRole::Sensor, 17),
            (DeviceRole::Sensor, 200),
            (DeviceRole::Gateway, 3),
        ] {
            let mut bad = certificate(2);
            bad.role = role;
            bad.key_commitment = Some(KeyCommitment {
                first_generation: 1,
                height,
                root: [1; 32],
            });
            let mut batch = vec![certificate(1), bad.clone()];
            assert!(
                matches!(
                    issue_merkle_certificates(2, &mut batch),
                    Err(Error::InvalidConfig(_))
                ),
                "{role:?} {height}"
            );
            // Signed by an authority that did not check, it is refused all
            // the same.
            bad.issue(&Keyed(1));
            assert_eq!(
                bad.verify(role, 5, &BTreeSet::new(), &Keyed(1)),
                Err(Error::Authentication)
            );
        }
    }

    /// A device that holds the anchors of two batches accepts the
    /// certificates of both and of no other.
    #[test]
    fn several_anchors_accept_the_certificates_of_their_batches() {
        let mut first: Vec<DeviceCertificate> = (1..=3).map(certificate).collect();
        let mut second: Vec<DeviceCertificate> = (4..=9).map(certificate).collect();
        let mut third: Vec<DeviceCertificate> = (10..=11).map(certificate).collect();
        let anchors = MerkleAnchors(vec![
            issue_merkle_certificates(2, &mut first).unwrap(),
            issue_merkle_certificates(3, &mut second).unwrap(),
        ]);
        issue_merkle_certificates(2, &mut third).unwrap();
        let verify = |certificate: &DeviceCertificate| {
            certificate.verify(DeviceRole::Sensor, 5, &BTreeSet::new(), &anchors)
        };
        for certificate in first.iter().chain(&second) {
            verify(certificate).unwrap();
        }
        for certificate in &third {
            assert_eq!(verify(certificate), Err(Error::Authentication));
        }
        assert!(!MerkleAnchors::default().verify(b"m", &[0; 66]));
        // The path computed from the leaves alone is the tree's.
        let leaves = leaves(5);
        let tree = MerkleTree::build(3, &leaves).unwrap();
        assert_eq!(tree.leaves().len(), 8);
        for index in 0..8 {
            assert_eq!(
                path_from_leaves(3, tree.leaves(), index).unwrap(),
                tree.path(index).unwrap()
            );
        }
    }

    /// A batch laid out by cluster: every cluster fills one aligned subtree,
    /// each member derives the same anchor for it, and under that anchor a
    /// member's certificate needs the siblings inside the subtree only,
    /// while a certificate of another cluster does not verify at all.
    #[test]
    fn a_clustered_batch_gives_each_cluster_its_own_anchor() {
        let mut clusters: Vec<Vec<DeviceCertificate>> = vec![
            (1..=3).map(certificate).collect(),
            (11..=15).map(certificate).collect(),
            vec![certificate(21)],
        ];
        let anchor = issue_clustered_certificates(6, 3, &mut clusters).unwrap();
        let verify = |certificate: &DeviceCertificate, under: &MerkleAnchor| {
            certificate
                .verify(DeviceRole::Sensor, 5, &BTreeSet::new(), under)
                .is_ok()
        };
        let mut anchors = Vec::new();
        for cluster in &clusters {
            let leaves: Vec<Digest> = cluster.iter().map(certificate_leaf).collect();
            let expected = MerkleAnchor {
                height: 3,
                root: subtree_root(3, &leaves).unwrap(),
            };
            for certificate in cluster {
                assert!(verify(certificate, &anchor));
                assert_eq!(certificate.pa_signature.len(), 2 + 6 * 32);
                assert_eq!(
                    anchor.cluster_anchor(
                        &certificate.signing_bytes(),
                        &certificate.pa_signature,
                        3
                    ),
                    Some(expected)
                );
            }
            anchors.push(expected);
        }
        assert!(anchors[0] != anchors[1] && anchors[1] != anchors[2] && anchors[0] != anchors[2]);
        for (index, cluster) in clusters.iter().enumerate() {
            for certificate in cluster {
                let mut short = certificate.clone();
                short.pa_signature = cluster_proof(&certificate.pa_signature, 3).unwrap();
                assert_eq!(short.pa_signature.len(), 2 + 3 * 32);
                for (other, cluster_anchor) in anchors.iter().enumerate() {
                    assert_eq!(verify(&short, cluster_anchor), other == index);
                }
                // The whole proof is for the batch's anchor and the short
                // one for the cluster's: neither passes for the other.
                assert!(!verify(certificate, &anchors[index]));
                assert!(!verify(&short, &anchor));
            }
        }
        // The anchor of a cluster is derived from a certificate that
        // verifies, in a subtree lower than the tree.
        let member = &clusters[1][2];
        let (content, proof) = (member.signing_bytes(), &member.pa_signature);
        let mut wrong = proof.clone();
        wrong[40] ^= 1;
        assert_eq!(anchor.cluster_anchor(&content, &wrong, 3), None);
        assert_eq!(anchor.cluster_anchor(b"another", proof, 3), None);
        for height in [0u8, 6, 7, 17] {
            assert_eq!(anchor.cluster_anchor(&content, proof, height), None);
            assert_eq!(cluster_proof(proof, height), None, "height {height}");
        }
        assert!(anchor.cluster_anchor(&content, proof, 5).is_some());
        assert_eq!(cluster_proof(&proof[..proof.len() - 1], 3), None);
        assert_eq!(cluster_proof(&proof[..2 + 3 * 32], 3), None);
    }

    /// The layout written out: cluster `k` starts at leaf `k * 2^c` and
    /// unused places are void.
    #[test]
    fn a_clustered_batch_is_laid_out_by_position() {
        let leaf = |certificate: &DeviceCertificate| {
            hash(&[b"EPICWSN-v1/merkle-leaf", &certificate.signing_bytes()])
        };
        let node = |l: &Digest, r: &Digest| hash(&[b"EPICWSN-v1/merkle-node", l, r]);
        let void = hash(&[b"EPICWSN-v1/merkle-void"]);
        let mut clusters = vec![vec![certificate(1)], vec![certificate(2), certificate(3)]];
        let anchor = issue_clustered_certificates(2, 1, &mut clusters).unwrap();
        assert_eq!(
            anchor.root,
            node(
                &node(&leaf(&clusters[0][0]), &void),
                &node(&leaf(&clusters[1][0]), &leaf(&clusters[1][1]))
            )
        );
        assert_eq!(clusters[1][1].pa_signature[..2], [3, 0]);
        assert_eq!(
            cluster_proof(&clusters[1][1].pa_signature, 1).unwrap()[..2],
            [1, 0]
        );
        // What does not fit: a cluster larger than its subtree, more
        // clusters than subtrees, an empty cluster, a subtree as high as the
        // tree, a device named twice.
        let three = || (1..=3).map(certificate).collect::<Vec<_>>();
        assert!(issue_clustered_certificates(2, 1, &mut [three()]).is_err());
        assert!(
            issue_clustered_certificates(
                2,
                1,
                &mut [
                    vec![certificate(1)],
                    vec![certificate(2)],
                    vec![certificate(3)]
                ]
            )
            .is_err()
        );
        assert!(issue_clustered_certificates(2, 1, &mut [vec![certificate(1)], vec![]]).is_err());
        assert!(issue_clustered_certificates(2, 2, &mut [three()]).is_err());
        assert!(issue_clustered_certificates(2, 0, &mut [three()]).is_err());
        assert_eq!(
            issue_clustered_certificates(3, 1, &mut [vec![certificate(1), certificate(1)]]),
            Err(Error::DuplicateId)
        );
        // A plain batch keeps its own errors.
        assert_eq!(
            issue_merkle_certificates(0, &mut three()),
            Err(Error::InvalidConfig("tree height must be 1..=16"))
        );
        // No leaf at all is a tree of void leaves.
        assert_eq!(
            subtree_root(2, &[]).unwrap(),
            MerkleTree::build(2, &[empty_leaf()]).unwrap().root()
        );
        // A proof longer than any tree's is not cut.
        assert_eq!(cluster_proof(&[0u8; 2 + 17 * 32], 3), None);
        assert!(cluster_proof(&[0u8; 2 + 16 * 32], 3).is_some());
    }

    /// Clusters number their sensors from 1, so two clusters of a batch use
    /// the same identifiers. Under a cluster's anchor the two certificates
    /// with one identifier cannot be confused: the other cluster's does not
    /// verify. Under the batch's anchor both verify, as both would under
    /// one authority's signature.
    #[test]
    fn clusters_may_reuse_identifiers_and_their_anchors_tell_them_apart() {
        let mut clusters: Vec<Vec<DeviceCertificate>> = (0..2u8)
            .map(|cluster| {
                (1..=4)
                    .map(|id| {
                        let mut c = certificate(id);
                        c.verifying_key[1] = cluster;
                        c
                    })
                    .collect()
            })
            .collect();
        let batch = issue_clustered_certificates(4, 2, &mut clusters).unwrap();
        let anchor_of = |certificate: &DeviceCertificate| {
            batch
                .cluster_anchor(&certificate.signing_bytes(), &certificate.pa_signature, 2)
                .unwrap()
        };
        let first = anchor_of(&clusters[0][0]);
        let second = anchor_of(&clusters[1][0]);
        let verify = |certificate: &DeviceCertificate, under: &MerkleAnchor| {
            certificate
                .verify(DeviceRole::Sensor, 5, &BTreeSet::new(), under)
                .is_ok()
        };
        for (ours, theirs) in clusters[0].iter().zip(&clusters[1]) {
            assert_eq!(ours.device_id, theirs.device_id);
            let short = |certificate: &DeviceCertificate| {
                let mut short = certificate.clone();
                short.pa_signature = cluster_proof(&certificate.pa_signature, 2).unwrap();
                short
            };
            assert!(verify(&short(ours), &first) && !verify(&short(theirs), &first));
            assert!(verify(&short(theirs), &second) && !verify(&short(ours), &second));
            // The batch's anchor does not tell them apart.
            assert!(verify(ours, &batch) && verify(theirs, &batch));
        }
    }

    /// A commitment of an impossible height, which no decoder yields,
    /// covers no generation and accepts no key.
    #[test]
    fn a_commitment_of_an_impossible_height_accepts_nothing() {
        let leaf = KeyCommitment::key_leaf(9, 4, b"key");
        for height in [0u8, 17, 32, 33, 255] {
            let void = KeyCommitment {
                first_generation: 4,
                height,
                root: leaf,
            };
            assert_eq!(void.index_of(4), None, "height {height}");
            assert!(!void.verify(9, 4, b"key", &[]), "height {height}");
        }
    }

    #[test]
    fn a_key_commitment_accepts_a_key_for_its_own_sensor_and_generation_only() {
        let first = 40u32;
        let keys: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 800]).collect();
        let leaves: Vec<Digest> = keys
            .iter()
            .enumerate()
            .map(|(i, key)| KeyCommitment::key_leaf(9, first + i as u32, key))
            .collect();
        let tree = MerkleTree::build(3, &leaves).unwrap();
        let commitment = KeyCommitment {
            first_generation: first,
            height: 3,
            root: tree.root(),
        };
        assert_eq!(commitment.path_len(), 96);
        assert_eq!(
            KeyCommitment::decode(&commitment.encode()).unwrap(),
            commitment
        );
        for (i, key) in keys.iter().enumerate() {
            let generation = first + i as u32;
            let path = tree.path(i as u32).unwrap();
            assert!(commitment.verify(9, generation, key, &path));
            assert!(!commitment.verify(8, generation, key, &path));
            assert!(!commitment.verify(9, generation, &keys[(i + 1) % 8], &path));
            assert!(!commitment.verify(9, generation, key, &path[..64]));
            if i + 1 < keys.len() {
                assert!(!commitment.verify(9, generation + 1, key, &path));
            }
        }
        // Generations outside the window have no key.
        let path = tree.path(0).unwrap();
        assert_eq!(commitment.index_of(39), None);
        assert_eq!(commitment.index_of(40), Some(0));
        assert_eq!(commitment.index_of(47), Some(7));
        assert_eq!(commitment.index_of(48), None);
        assert!(!commitment.verify(9, 39, &keys[0], &path));
        assert!(!commitment.verify(9, 48, &keys[0], &path));
        let last = KeyCommitment {
            first_generation: u32::MAX - 1,
            height: 3,
            root: [0; 32],
        };
        assert_eq!(last.index_of(u32::MAX), Some(1));
        assert_eq!(last.index_of(0), None);
        let mut wire = commitment.encode();
        wire[4] = 0;
        assert!(KeyCommitment::decode(&wire).is_err());
    }
}
