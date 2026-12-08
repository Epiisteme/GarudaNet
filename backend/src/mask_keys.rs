//! Authenticated pairwise mask-key establishment between sensors.
//!
//! Secure aggregation needs one secret per pair of sensors that the
//! aggregator and gateway do not know. The link keys from the join cannot
//! provide it: they are shared with the gateway. This module establishes the
//! pairwise roots end to end, with the gateway acting as an untrusted relay.
//!
//! For one mask-key generation each sensor publishes a fresh ML-KEM-512
//! public key signed with its ML-DSA identity. For every pair, the sensor
//! with the lower identifier encapsulates to the other's key and signs the
//! digests of all its ciphertexts. The recipient verifies that signature
//! before it decapsulates, so a relay cannot substitute a ciphertext of its
//! own. The recipient answers with a key-confirmation tag. Both ends derive
//! the pairwise root with [`derive_pairwise_seed`] over a transcript that
//! binds the cluster, the generation, both certificates, the full set of
//! advertised keys and the ciphertext.
//!
//! The roots feed [`crate::aggregation::SecAggNode`]. They are never
//! transmitted, never secret-shared and never revealed during recovery.
//!
//! A sensor whose certificate carries a [`KeyCommitment`] does not sign its
//! advertisement. Its keys for a run of generations were fixed when it was
//! provisioned ([`CommittedMaskKeys`]), the certificate holds the root of a
//! Merkle tree over them, and the advertisement carries the key's inclusion
//! path: a few hundred bytes checked with a few hashes, where the signature
//! is 2,420 bytes and an ML-DSA-44 verification. A peer applies whichever
//! check the certificate it holds for the sender calls for, so the choice
//! is the authority's and no message can change it. The signature over the
//! ciphertext digests is unchanged.
//!
//! A committed key is the same in every attempt of a generation, so it
//! cannot make an attempt fresh as a newly drawn key does. An advertisement
//! of a committed key therefore carries a random value drawn for the
//! attempt, which enters the digest of the advertised set that every bundle
//! signature covers. A bundle signed in an earlier attempt then fails at a
//! sensor that has begun again.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Seed,
    aggregation::{MAX_MEMBER_ID, PairwiseRoots},
    crypto::{ct_eq, hash, kdf, mac, os_random},
    error::{Error, Result},
    join::{Cursor, DeviceCertificate, DeviceRole, derive_pairwise_seed, push_len16},
    merkle::{KeyCommitment, MerkleAnchor, MerkleTree, certificate_leaf, subtree_root},
    pqc::{
        ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES, MlKem512GenerationKey,
        ml_kem_512_encapsulate,
    },
    pqc_join::verifier_from_certificate,
    protocol::{AttestationSigner, AttestationVerifier},
};

fn scope(cluster: u8, generation: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = cluster;
    out[1..].copy_from_slice(&generation.to_le_bytes());
    out
}

/// Length of the random value a committed sensor draws for every attempt.
pub const ATTEMPT_NONCE_BYTES: usize = 16;

/// What the digest of the advertised set holds for one sensor: its key and,
/// for a committed key, the value drawn for the attempt.
fn advertised_digest(key: &[u8], nonce: &[u8]) -> Digest {
    hash(&[b"EPICWSN-v1/mask-key-public", key, nonce])
}

fn ciphertext_digest(ciphertext: &[u8]) -> Digest {
    hash(&[b"EPICWSN-v1/mask-key-ciphertext", ciphertext])
}

/// PA-verified sensor certificates for one cluster. It fixes the roster of a
/// mask-key generation and supplies the keys that authenticate every peer.
pub struct PeerDirectory {
    certificates: BTreeMap<NodeId, DeviceCertificate>,
}

impl PeerDirectory {
    /// Accepts only unrevoked, in-validity sensor certificates signed by the
    /// provisioning authority, with unique identifiers in `1..=64`.
    pub fn verified(
        certificates: impl IntoIterator<Item = DeviceCertificate>,
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
        provisioning_authority: &impl AttestationVerifier,
    ) -> Result<Self> {
        let mut verified = BTreeMap::new();
        for certificate in certificates {
            certificate.verify(DeviceRole::Sensor, epoch, revoked, provisioning_authority)?;
            if !(1..=MAX_MEMBER_ID).contains(&certificate.device_id) {
                return Err(Error::InvalidConfig("member ids must be 1..=64"));
            }
            if verified
                .insert(certificate.device_id, certificate)
                .is_some()
            {
                return Err(Error::DuplicateId);
            }
        }
        if verified.len() < 2 {
            return Err(Error::InvalidConfig("mask keys need at least two sensors"));
        }
        Ok(Self {
            certificates: verified,
        })
    }

    pub fn members(&self) -> BTreeSet<NodeId> {
        self.certificates.keys().copied().collect()
    }

    fn certificate(&self, node: NodeId) -> Result<&DeviceCertificate> {
        self.certificates.get(&node).ok_or(Error::RosterMismatch)
    }

    fn verifier(&self, node: NodeId) -> Result<Box<dyn AttestationVerifier>> {
        verifier_from_certificate(self.certificate(node)?)
    }

    /// What the establishment transcript holds for a member: a digest of
    /// what the authority certified. The authority's evidence is left out,
    /// so sensors that hold a peer's certificate with a signature, a whole
    /// proof, a cluster proof or none derive one digest.
    fn certificate_digest(&self, node: NodeId) -> Result<Digest> {
        Ok(hash(&[
            b"EPICWSN-v1/certificate-digest",
            &self.certificate(node)?.signing_bytes(),
        ]))
    }

    /// The directory of a cluster whose certificates fill one aligned
    /// subtree of a batch, given whole. `leaves` are the leaves of that
    /// subtree in order, void ones after the last omitted: a sensor's
    /// certificate, or the bare leaf digest of a device that is not a
    /// member, such as the gateway or a revoked sensor. The subtree's root
    /// is recomputed and must be the cluster's anchor, so no certificate
    /// needs a proof; a certificate's own evidence is not looked at. Every
    /// certificate given must be an unrevoked sensor's within its validity,
    /// with an identifier in `1..=64`; a sensor that is expired or revoked
    /// is given as a bare leaf, like the gateway.
    ///
    /// The roster is the certificates given, as it is for
    /// [`verified`](Self::verified): whoever supplies the leaves decides
    /// which members appear, and cannot make a device appear that the
    /// authority did not certify in this cluster. `cluster` must be an
    /// anchor obtained from [`MerkleAnchor::cluster_anchor`] or provisioned:
    /// a bare leaf is taken as given, and it is the anchor's height that
    /// keeps an interior node from standing in for leaves.
    pub fn verified_cluster(
        leaves: impl IntoIterator<Item = ClusterLeaf>,
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
        cluster: &MerkleAnchor,
    ) -> Result<Self> {
        // No more leaves than the subtree has, checked before any is kept.
        let capacity = 1usize << cluster.height.min(crate::merkle::MAX_HEIGHT);
        let leaves: Vec<ClusterLeaf> = leaves.into_iter().take(capacity + 1).collect();
        if leaves.len() > capacity {
            return Err(Error::Authentication);
        }
        let digests: Vec<Digest> = leaves
            .iter()
            .map(|leaf| match leaf {
                ClusterLeaf::Certificate(certificate) => certificate_leaf(certificate),
                ClusterLeaf::Other(digest) => *digest,
            })
            .collect();
        if subtree_root(cluster.height, &digests).map_err(|_| Error::Authentication)?
            != cluster.root
        {
            return Err(Error::Authentication);
        }
        let mut verified = BTreeMap::new();
        for leaf in leaves {
            let ClusterLeaf::Certificate(certificate) = leaf else {
                continue;
            };
            certificate.check_policy(DeviceRole::Sensor, epoch, revoked)?;
            if !(1..=MAX_MEMBER_ID).contains(&certificate.device_id) {
                return Err(Error::InvalidConfig("member ids must be 1..=64"));
            }
            if verified
                .insert(certificate.device_id, certificate)
                .is_some()
            {
                return Err(Error::DuplicateId);
            }
        }
        if verified.len() < 2 {
            return Err(Error::InvalidConfig("mask keys need at least two sensors"));
        }
        Ok(Self {
            certificates: verified,
        })
    }
}

/// One leaf of a cluster's subtree, as [`PeerDirectory::verified_cluster`]
/// takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterLeaf {
    /// A member's certificate. Its evidence may be empty.
    Certificate(DeviceCertificate),
    /// The leaf digest of a device that is not a member of the roster.
    Other(Digest),
}

/// A sensor's ML-KEM-512 keys for `2^height` consecutive mask-key
/// generations, fixed when the sensor is provisioned and committed to in its
/// certificate.
///
/// The keys come from a chain of seeds. The key of a generation is ML-KEM
/// key generation on a value derived from that generation's seed, and the
/// next seed is a one-way function of the current one. The sensor keeps one
/// seed. [`retire`](Self::retire) replaces it with its successor, and
/// [`MaskKeySetup::finish_committed`] retires a generation when its roots
/// are established. From then on the sensor holds nothing from which that
/// generation's key could be rebuilt.
///
/// What this does and does not give:
///
/// * The key of a generation can be rebuilt until the sensor finishes that
///   generation or moves to a later one. A sensor that abandoned an
///   establishment which its peers completed can still rebuild the key
///   until it begins the next generation.
/// * Whoever holds a seed can compute every later key of the window. A
///   sensor whose seed was copied does not recover its secrecy when the
///   intruder leaves, and whoever computed the chain from its first seed
///   holds every key: a sensor computes its own chain.
/// * The chain moves forward only, and [`key`](Self::key) moves it to the
///   generation asked for, destroying the seeds it passes. The generation
///   is the caller's configuration and must not be taken from the relay.
/// * A generation that some sensors finished cannot be run again by them,
///   so an establishment that a relay lets only some sensors complete costs
///   the cluster a generation, and the window is finite.
///
/// The tree over the keys is public. A device stores its leaves, 32 bytes
/// per generation, and computes a path when it advertises
/// ([`crate::merkle::path_from_leaves`]); this type keeps the whole tree.
/// [`resume`](Self::resume) rebuilds it from what a device persists.
pub struct CommittedMaskKeys {
    node: NodeId,
    first_generation: u32,
    tree: MerkleTree,
    /// Generations retired so far; `seed` belongs to the next one.
    position: u32,
    seed: Seed,
    /// What the establishments begun on this chain watch.
    live: Arc<ChainLive>,
}

/// The state of a chain that an establishment begun on it can see: how
/// many establishments were begun, and how many generations are retired.
/// An establishment holds a generation key of its own, so without this a
/// stale one could go on decapsulating after the chain had moved on. It
/// works only while it is the last one begun and its generation is not
/// retired, and it finishes only with the very chain it was begun on.
#[derive(Debug)]
struct ChainLive {
    begun: AtomicU32,
    retired: AtomicU32,
}

fn generation_key(seed: &Seed) -> MlKem512GenerationKey {
    let mut material = [0u8; 64];
    kdf(seed, b"mask-key-generation", &[], &mut material);
    let key = MlKem512GenerationKey::from_seed(&material);
    material.zeroize();
    key
}

fn next_seed(seed: &Seed) -> Seed {
    let mut next = [0u8; 32];
    kdf(seed, b"mask-key-ratchet", &[], &mut next);
    next
}

impl CommittedMaskKeys {
    /// Draws a seed and computes the keys and their tree: `2^height` ML-KEM
    /// key generations, done once.
    pub fn generate(node: NodeId, first_generation: u32, height: u8) -> Result<Self> {
        let mut seed = [0u8; 32];
        os_random(&mut seed)?;
        let keys = Self::from_seed(node, first_generation, height, seed);
        seed.zeroize();
        keys
    }

    /// The keys that follow from `seed`.
    pub fn from_seed(node: NodeId, first_generation: u32, height: u8, seed: Seed) -> Result<Self> {
        if !(1..=MAX_MEMBER_ID).contains(&node) {
            return Err(Error::InvalidConfig("member ids must be 1..=64"));
        }
        if !(1..=crate::merkle::MAX_HEIGHT).contains(&height)
            || first_generation
                .checked_add(((1u64 << height) - 1) as u32)
                .is_none()
        {
            return Err(Error::InvalidConfig(
                "committed generations do not fit the tree or the counter",
            ));
        }
        let mut leaves = Vec::with_capacity(1 << height);
        let mut chain = seed;
        for index in 0..1u32 << height {
            let key = generation_key(&chain);
            leaves.push(KeyCommitment::key_leaf(
                node,
                first_generation + index,
                &key.public_key_bytes()?,
            ));
            let next = next_seed(&chain);
            chain.zeroize();
            chain = next;
        }
        chain.zeroize();
        Ok(Self {
            node,
            first_generation,
            tree: MerkleTree::build(height, &leaves)?,
            position: 0,
            seed,
            live: Arc::new(ChainLive {
                begun: AtomicU32::new(0),
                retired: AtomicU32::new(0),
            }),
        })
    }

    /// The chain as a device restores it after a restart: its current seed,
    /// the number of generations retired, and the public leaves. The first
    /// seed is not needed and must not have been kept.
    pub fn resume(
        node: NodeId,
        first_generation: u32,
        height: u8,
        position: u32,
        seed: Seed,
        leaves: &[Digest],
    ) -> Result<Self> {
        if !(1..=MAX_MEMBER_ID).contains(&node) {
            return Err(Error::InvalidConfig("member ids must be 1..=64"));
        }
        let tree = MerkleTree::build(height, leaves)?;
        if leaves.len() != 1usize << height
            || u64::from(position) > 1u64 << height
            || first_generation
                .checked_add(((1u64 << height) - 1) as u32)
                .is_none()
        {
            return Err(Error::InvalidConfig(
                "committed generations do not fit the tree or the counter",
            ));
        }
        // The seed must be the one the leaf at its position was made from:
        // a seed declared at another position would advertise keys no peer
        // accepts, and moving on from it would destroy seeds for nothing.
        if u64::from(position) < 1u64 << height {
            let expected = KeyCommitment::key_leaf(
                node,
                first_generation + position,
                &generation_key(&seed).public_key_bytes()?,
            );
            if leaves[position as usize] != expected {
                return Err(Error::Authentication);
            }
        }
        Ok(Self {
            node,
            first_generation,
            tree,
            position,
            seed,
            live: Arc::new(ChainLive {
                begun: AtomicU32::new(0),
                retired: AtomicU32::new(position),
            }),
        })
    }

    /// What a device persists to [`resume`](Self::resume): the number of
    /// generations retired, the current seed, which is secret, and the
    /// public leaves.
    pub fn state(&self) -> (u32, Seed, &[Digest]) {
        (self.position, self.seed, self.tree.leaves())
    }

    pub fn node(&self) -> NodeId {
        self.node
    }

    /// Whether the key of `generation` can no longer be rebuilt: it was
    /// retired, passed over, or was never one of the committed ones.
    pub fn is_retired(&self, generation: u32) -> bool {
        self.commitment()
            .index_of(generation)
            .is_none_or(|index| index < self.position)
    }

    /// What the sensor's certificate carries.
    pub fn commitment(&self) -> KeyCommitment {
        KeyCommitment {
            first_generation: self.first_generation,
            height: self.tree.height(),
            root: self.tree.root(),
        }
    }

    /// Generations whose key this sensor can still produce.
    pub fn remaining(&self) -> u32 {
        ((1u64 << self.tree.height()) - u64::from(self.position)) as u32
    }

    fn step(&mut self) {
        let next = next_seed(&self.seed);
        self.seed.zeroize();
        self.seed = next;
        self.position += 1;
        self.live.retired.store(self.position, Ordering::SeqCst);
    }

    /// Moves the chain to `generation`, destroying the seeds of the
    /// generations passed over. A retired generation cannot be returned to.
    fn seek(&mut self, generation: u32) -> Result<u32> {
        let index = self
            .commitment()
            .index_of(generation)
            .filter(|index| *index >= self.position)
            .ok_or(Error::InvalidState)?;
        while self.position < index {
            self.step();
        }
        Ok(index)
    }

    /// The key of `generation` and its inclusion path. The chain stays at
    /// this generation, so an establishment that fails can be run again
    /// with the same key.
    pub fn key(&mut self, generation: u32) -> Result<(MlKem512GenerationKey, Vec<u8>)> {
        let index = self.seek(generation)?;
        Ok((generation_key(&self.seed), self.tree.path(index)?))
    }

    /// Destroys the seed of `generation` and of every earlier one. Calling
    /// it again for the same or an earlier generation changes nothing.
    pub fn retire(&mut self, generation: u32) -> Result<()> {
        let index = self
            .commitment()
            .index_of(generation)
            .ok_or(Error::InvalidState)?;
        if index >= self.position {
            self.seek(generation)?;
            self.step();
        }
        Ok(())
    }
}

impl Drop for CommittedMaskKeys {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// A sensor's ML-KEM public key for one mask-key generation. `signature`
/// authenticates it: an ML-DSA signature by the sensor's identity key, or,
/// if the sensor's certificate carries a [`KeyCommitment`], the value drawn
/// for the attempt ([`ATTEMPT_NONCE_BYTES`]) followed by the key's inclusion
/// path under that commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskKeyAdvert {
    pub node: NodeId,
    pub cluster: u8,
    pub generation: u32,
    pub kem_public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl MaskKeyAdvert {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-v1/mask-key-advert".to_vec();
        out.extend_from_slice(&scope(self.cluster, self.generation));
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&(self.kem_public_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.kem_public_key);
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.kem_public_key.len() != ML_KEM_512_PUBLIC_KEY_BYTES {
            return Err(Error::InvalidFrame);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&scope(self.cluster, self.generation));
        out.extend_from_slice(&self.kem_public_key);
        push_len16(&mut out, &self.signature)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let advert = Self {
            node: cursor.u16()?,
            cluster: cursor.u8()?,
            generation: cursor.u32()?,
            kem_public_key: cursor.take(ML_KEM_512_PUBLIC_KEY_BYTES)?.to_vec(),
            signature: cursor.len16()?,
        };
        cursor.finish()?;
        Ok(advert)
    }
}

fn bundle_signing_bytes(
    cluster: u8,
    generation: u32,
    sender: NodeId,
    advert_digest: &Digest,
    digests: &[(NodeId, Digest)],
) -> Vec<u8> {
    let mut out = b"EPICWSN-v1/mask-key-bundle".to_vec();
    out.extend_from_slice(&scope(cluster, generation));
    out.extend_from_slice(&sender.to_le_bytes());
    out.extend_from_slice(advert_digest);
    out.push(digests.len() as u8);
    for (recipient, digest) in digests {
        out.extend_from_slice(&recipient.to_le_bytes());
        out.extend_from_slice(digest);
    }
    out
}

/// Every ciphertext one sensor produced, with one signature over the digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskKeyBundle {
    pub sender: NodeId,
    pub cluster: u8,
    pub generation: u32,
    /// `(recipient, ML-KEM ciphertext)` in ascending recipient order.
    pub entries: Vec<(NodeId, Vec<u8>)>,
    pub signature: Vec<u8>,
}

impl MaskKeyBundle {
    fn digests(&self) -> Vec<(NodeId, Digest)> {
        self.entries
            .iter()
            .map(|(recipient, ciphertext)| (*recipient, ciphertext_digest(ciphertext)))
            .collect()
    }

    /// Splits the bundle into one delivery per recipient. A relay performs
    /// this step; it needs no secret and cannot alter what recipients accept.
    pub fn deliveries(&self) -> Vec<MaskKeyDelivery> {
        let digests = self.digests();
        self.entries
            .iter()
            .map(|(recipient, ciphertext)| MaskKeyDelivery {
                sender: self.sender,
                recipient: *recipient,
                cluster: self.cluster,
                generation: self.generation,
                ciphertext: ciphertext.clone(),
                digests: digests.clone(),
                signature: self.signature.clone(),
            })
            .collect()
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.sender.to_le_bytes());
        out.extend_from_slice(&scope(self.cluster, self.generation));
        out.push(u8::try_from(self.entries.len()).map_err(|_| Error::InvalidFrame)?);
        for (recipient, ciphertext) in &self.entries {
            if ciphertext.len() != ML_KEM_512_CIPHERTEXT_BYTES {
                return Err(Error::InvalidFrame);
            }
            out.extend_from_slice(&recipient.to_le_bytes());
            out.extend_from_slice(ciphertext);
        }
        push_len16(&mut out, &self.signature)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let sender = cursor.u16()?;
        let cluster = cursor.u8()?;
        let generation = cursor.u32()?;
        let count = usize::from(cursor.u8()?);
        if count >= usize::from(MAX_MEMBER_ID) {
            return Err(Error::InvalidFrame);
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push((
                cursor.u16()?,
                cursor.take(ML_KEM_512_CIPHERTEXT_BYTES)?.to_vec(),
            ));
        }
        let signature = cursor.len16()?;
        cursor.finish()?;
        Ok(Self {
            sender,
            cluster,
            generation,
            entries,
            signature,
        })
    }
}

/// One ciphertext with the sender's signed digest list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskKeyDelivery {
    pub sender: NodeId,
    pub recipient: NodeId,
    pub cluster: u8,
    pub generation: u32,
    pub ciphertext: Vec<u8>,
    pub digests: Vec<(NodeId, Digest)>,
    pub signature: Vec<u8>,
}

impl MaskKeyDelivery {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.ciphertext.len() != ML_KEM_512_CIPHERTEXT_BYTES {
            return Err(Error::InvalidFrame);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.sender.to_le_bytes());
        out.extend_from_slice(&self.recipient.to_le_bytes());
        out.extend_from_slice(&scope(self.cluster, self.generation));
        out.extend_from_slice(&self.ciphertext);
        out.push(u8::try_from(self.digests.len()).map_err(|_| Error::InvalidFrame)?);
        for (recipient, digest) in &self.digests {
            out.extend_from_slice(&recipient.to_le_bytes());
            out.extend_from_slice(digest);
        }
        push_len16(&mut out, &self.signature)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let sender = cursor.u16()?;
        let recipient = cursor.u16()?;
        let cluster = cursor.u8()?;
        let generation = cursor.u32()?;
        let ciphertext = cursor.take(ML_KEM_512_CIPHERTEXT_BYTES)?.to_vec();
        let count = usize::from(cursor.u8()?);
        if count >= usize::from(MAX_MEMBER_ID) {
            return Err(Error::InvalidFrame);
        }
        let mut digests = Vec::with_capacity(count);
        for _ in 0..count {
            digests.push((cursor.u16()?, cursor.array()?));
        }
        let signature = cursor.len16()?;
        cursor.finish()?;
        Ok(Self {
            sender,
            recipient,
            cluster,
            generation,
            ciphertext,
            digests,
            signature,
        })
    }
}

/// Key confirmation from the decapsulating sensor to the encapsulating one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskKeyConfirm {
    pub sender: NodeId,
    pub recipient: NodeId,
    pub cluster: u8,
    pub generation: u32,
    pub tag: Digest,
}

impl MaskKeyConfirm {
    pub const ENCODED_BYTES: usize = 2 + 2 + 5 + 32;

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut out = [0u8; Self::ENCODED_BYTES];
        out[..2].copy_from_slice(&self.sender.to_le_bytes());
        out[2..4].copy_from_slice(&self.recipient.to_le_bytes());
        out[4..9].copy_from_slice(&scope(self.cluster, self.generation));
        out[9..].copy_from_slice(&self.tag);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let confirm = Self {
            sender: cursor.u16()?,
            recipient: cursor.u16()?,
            cluster: cursor.u8()?,
            generation: cursor.u32()?,
            tag: cursor.array()?,
        };
        cursor.finish()?;
        Ok(confirm)
    }
}

fn confirm_tag(root: &Seed, transcript: &Digest) -> Digest {
    let mut key = [0u8; 32];
    kdf(root, b"mask-key-confirm", &[], &mut key);
    let tag = mac(&key, b"mask-key-confirm", transcript);
    key.zeroize();
    tag
}

/// One sensor's side of pairwise mask-key establishment for one generation.
pub struct MaskKeySetup {
    id: NodeId,
    cluster: u8,
    generation: u32,
    members: BTreeSet<NodeId>,
    key: MlKem512GenerationKey,
    own_public_key: Vec<u8>,
    peer_keys: BTreeMap<NodeId, Vec<u8>>,
    advert_digest: Option<Digest>,
    roots: BTreeMap<NodeId, Seed>,
    awaiting_confirm: BTreeMap<NodeId, Digest>,
    encapsulated: bool,
    /// The commitment the generation key was taken under, if it is a
    /// committed key.
    committed: Option<KeyCommitment>,
    /// The value drawn for this attempt; empty for a signed key.
    own_nonce: Vec<u8>,
    /// For a committed key: the chain's shared state, the number of this
    /// establishment among those begun on the chain, and the position of
    /// its generation.
    live: Option<(Arc<ChainLive>, u32, u32)>,
}

impl MaskKeySetup {
    fn start(
        id: NodeId,
        cluster: u8,
        generation: u32,
        members: BTreeSet<NodeId>,
        key: MlKem512GenerationKey,
        committed: Option<KeyCommitment>,
        own_nonce: Vec<u8>,
    ) -> Result<(Self, MaskKeyAdvert)> {
        let own_public_key = key.public_key_bytes()?;
        let advert = MaskKeyAdvert {
            node: id,
            cluster,
            generation,
            kem_public_key: own_public_key.clone(),
            signature: Vec::new(),
        };
        Ok((
            Self {
                id,
                cluster,
                generation,
                members,
                key,
                own_public_key,
                peer_keys: BTreeMap::new(),
                advert_digest: None,
                roots: BTreeMap::new(),
                awaiting_confirm: BTreeMap::new(),
                encapsulated: false,
                committed,
                own_nonce,
                live: None,
            },
            advert,
        ))
    }

    /// Generates this sensor's generation key and its signed advertisement.
    /// Refused for a sensor whose certificate commits its keys: its peers
    /// accept a committed key only.
    pub fn begin(
        id: NodeId,
        cluster: u8,
        generation: u32,
        directory: &PeerDirectory,
        identity: &impl AttestationSigner,
    ) -> Result<(Self, MaskKeyAdvert)> {
        let members = directory.members();
        if !members.contains(&id) {
            return Err(Error::RosterMismatch);
        }
        if directory.certificate(id)?.key_commitment.is_some() {
            return Err(Error::InvalidConfig(
                "this sensor's certificate commits its generation keys",
            ));
        }
        let (setup, mut advert) = Self::start(
            id,
            cluster,
            generation,
            members,
            MlKem512GenerationKey::generate(),
            None,
            Vec::new(),
        )?;
        advert.signature = identity.sign(&advert.signing_bytes());
        Ok((setup, advert))
    }

    /// Takes this sensor's committed key for the generation and advertises
    /// it with a value drawn for this attempt and its inclusion path. `keys`
    /// must be the keys this sensor's certificate commits to. Finish with
    /// [`finish_committed`](Self::finish_committed).
    pub fn begin_committed(
        id: NodeId,
        cluster: u8,
        generation: u32,
        directory: &PeerDirectory,
        keys: &mut CommittedMaskKeys,
    ) -> Result<(Self, MaskKeyAdvert)> {
        let members = directory.members();
        if !members.contains(&id) {
            return Err(Error::RosterMismatch);
        }
        if keys.node() != id || directory.certificate(id)?.key_commitment != Some(keys.commitment())
        {
            return Err(Error::Authentication);
        }
        let (key, path) = keys.key(generation)?;
        // What a peer will check, checked here first.
        let commitment = keys.commitment();
        let index = commitment.index_of(generation).ok_or(Error::InvalidState)?;
        if !commitment.verify(id, generation, &key.public_key_bytes()?, &path) {
            return Err(Error::InvalidState);
        }
        let mut nonce = vec![0u8; ATTEMPT_NONCE_BYTES];
        os_random(&mut nonce)?;
        let (setup, mut advert) = Self::start(
            id,
            cluster,
            generation,
            members,
            key,
            Some(keys.commitment()),
            nonce.clone(),
        )?;
        nonce.extend_from_slice(&path);
        advert.signature = nonce;
        // From here on every establishment begun earlier on this chain is
        // stale.
        let number = keys.live.begun.fetch_add(1, Ordering::SeqCst) + 1;
        let mut setup = setup;
        setup.live = Some((Arc::clone(&keys.live), number, index));
        Ok((setup, advert))
    }

    /// Verifies one advertisement from every other roster member. The set
    /// must be complete: a relay cannot shrink the roster by withholding one.
    pub fn accept_adverts(
        &mut self,
        adverts: &[MaskKeyAdvert],
        directory: &PeerDirectory,
    ) -> Result<()> {
        self.check_live()?;
        if self.advert_digest.is_some() {
            return Err(Error::InvalidState);
        }
        let mut peer_keys = BTreeMap::new();
        let mut digests = BTreeMap::new();
        for advert in adverts {
            if advert.cluster != self.cluster
                || advert.generation != self.generation
                || !self.members.contains(&advert.node)
            {
                return Err(Error::RosterMismatch);
            }
            if advert.node == self.id {
                // A relay may reflect our own advertisement, unmodified.
                if advert.kem_public_key != self.own_public_key
                    || (self.committed.is_some()
                        && advert.signature.get(..ATTEMPT_NONCE_BYTES)
                            != Some(self.own_nonce.as_slice()))
                {
                    return Err(Error::Authentication);
                }
                continue;
            }
            // The sender's certificate says how its key is authenticated.
            // A committed key comes with the value its sender drew for
            // this attempt, which is not authenticated here: it takes
            // effect through the digest that the bundle signatures cover.
            let mut nonce: &[u8] = &[];
            let authentic = advert.kem_public_key.len() == ML_KEM_512_PUBLIC_KEY_BYTES
                && match &directory.certificate(advert.node)?.key_commitment {
                    Some(commitment) => advert
                        .signature
                        .split_at_checked(ATTEMPT_NONCE_BYTES)
                        .is_some_and(|(drawn, path)| {
                            nonce = drawn;
                            commitment.verify(
                                advert.node,
                                advert.generation,
                                &advert.kem_public_key,
                                path,
                            )
                        }),
                    None => directory
                        .verifier(advert.node)?
                        .verify(&advert.signing_bytes(), &advert.signature),
                };
            if !authentic {
                return Err(Error::Authentication);
            }
            digests.insert(
                advert.node,
                advertised_digest(&advert.kem_public_key, nonce),
            );
            if peer_keys
                .insert(advert.node, advert.kem_public_key.clone())
                .is_some()
            {
                return Err(Error::DuplicateId);
            }
        }
        if peer_keys.len() + 1 != self.members.len() {
            return Err(Error::RosterMismatch);
        }
        let scope = scope(self.cluster, self.generation);
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let digest = if *member == self.id {
                advertised_digest(&self.own_public_key, &self.own_nonce)
            } else {
                digests[member]
            };
            let mut part = member.to_le_bytes().to_vec();
            part.extend_from_slice(&digest);
            parts.push(part);
        }
        let mut input: Vec<&[u8]> = vec![b"EPICWSN-v1/mask-key-adverts", &scope];
        input.extend(parts.iter().map(Vec::as_slice));
        self.advert_digest = Some(hash(&input));
        self.peer_keys = peer_keys;
        Ok(())
    }

    fn transcript(
        &self,
        directory: &PeerDirectory,
        low: NodeId,
        high: NodeId,
        ciphertext: &[u8],
    ) -> Result<Digest> {
        let advert_digest = self.advert_digest.ok_or(Error::InvalidState)?;
        Ok(hash(&[
            b"EPICWSN-v1/mask-key-transcript",
            &scope(self.cluster, self.generation),
            &low.to_le_bytes(),
            &high.to_le_bytes(),
            &directory.certificate_digest(low)?,
            &directory.certificate_digest(high)?,
            &advert_digest,
            &ciphertext_digest(ciphertext),
        ]))
    }

    /// Encapsulates to every higher-numbered peer and signs the digests of
    /// the resulting ciphertexts. The highest-numbered sensor returns an
    /// empty bundle, which need not be sent.
    pub fn encapsulate(
        &mut self,
        directory: &PeerDirectory,
        identity: &impl AttestationSigner,
    ) -> Result<MaskKeyBundle> {
        self.check_live()?;
        let advert_digest = self.advert_digest.ok_or(Error::InvalidState)?;
        if self.encapsulated {
            return Err(Error::InvalidState);
        }
        self.encapsulated = true;
        let mut entries = Vec::new();
        let higher: Vec<NodeId> = self.members.range(self.id + 1..).copied().collect();
        for peer in higher {
            let (ciphertext, shared) = ml_kem_512_encapsulate(&self.peer_keys[&peer])?;
            let transcript = self.transcript(directory, self.id, peer, &ciphertext)?;
            self.roots.insert(
                peer,
                derive_pairwise_seed(shared.as_bytes(), &transcript, self.id, peer),
            );
            self.awaiting_confirm.insert(peer, transcript);
            entries.push((peer, ciphertext));
        }
        let mut bundle = MaskKeyBundle {
            sender: self.id,
            cluster: self.cluster,
            generation: self.generation,
            entries,
            signature: Vec::new(),
        };
        bundle.signature = identity.sign(&bundle_signing_bytes(
            self.cluster,
            self.generation,
            self.id,
            &advert_digest,
            &bundle.digests(),
        ));
        Ok(bundle)
    }

    /// Accepts the ciphertext a lower-numbered peer addressed to this sensor.
    /// The sender's signature over the digest list is verified, against this
    /// sensor's own view of the advertised keys, before decapsulation.
    pub fn accept_delivery(
        &mut self,
        delivery: &MaskKeyDelivery,
        directory: &PeerDirectory,
    ) -> Result<MaskKeyConfirm> {
        self.check_live()?;
        let advert_digest = self.advert_digest.ok_or(Error::InvalidState)?;
        if delivery.cluster != self.cluster
            || delivery.generation != self.generation
            || delivery.recipient != self.id
            || delivery.sender >= self.id
            || !self.members.contains(&delivery.sender)
        {
            return Err(Error::RosterMismatch);
        }
        if self.roots.contains_key(&delivery.sender) {
            return Err(Error::DuplicateId);
        }
        let listed = delivery
            .digests
            .iter()
            .filter(|(recipient, _)| *recipient == self.id)
            .collect::<Vec<_>>();
        if delivery.ciphertext.len() != ML_KEM_512_CIPHERTEXT_BYTES
            || listed.len() != 1
            || listed[0].1 != ciphertext_digest(&delivery.ciphertext)
            || !directory.verifier(delivery.sender)?.verify(
                &bundle_signing_bytes(
                    self.cluster,
                    self.generation,
                    delivery.sender,
                    &advert_digest,
                    &delivery.digests,
                ),
                &delivery.signature,
            )
        {
            return Err(Error::Authentication);
        }
        let shared = self.key.decapsulate(&delivery.ciphertext)?;
        let transcript =
            self.transcript(directory, delivery.sender, self.id, &delivery.ciphertext)?;
        let root = derive_pairwise_seed(shared.as_bytes(), &transcript, delivery.sender, self.id);
        let tag = confirm_tag(&root, &transcript);
        self.roots.insert(delivery.sender, root);
        Ok(MaskKeyConfirm {
            sender: self.id,
            recipient: delivery.sender,
            cluster: self.cluster,
            generation: self.generation,
            tag,
        })
    }

    /// Verifies key confirmation from a higher-numbered peer.
    pub fn accept_confirm(&mut self, confirm: &MaskKeyConfirm) -> Result<()> {
        self.check_live()?;
        if confirm.cluster != self.cluster
            || confirm.generation != self.generation
            || confirm.recipient != self.id
        {
            return Err(Error::RosterMismatch);
        }
        let transcript = self
            .awaiting_confirm
            .get(&confirm.sender)
            .ok_or(Error::InvalidState)?;
        let root = self.roots.get(&confirm.sender).ok_or(Error::InvalidState)?;
        if !ct_eq(&confirm_tag(root, transcript), &confirm.tag) {
            return Err(Error::Authentication);
        }
        self.awaiting_confirm.remove(&confirm.sender);
        Ok(())
    }

    /// A committed establishment works only while it is the last one begun
    /// on its chain and its generation is not retired.
    fn check_live(&self) -> Result<()> {
        match &self.live {
            Some((live, number, index))
                if live.begun.load(Ordering::SeqCst) != *number
                    || live.retired.load(Ordering::SeqCst) > *index =>
            {
                Err(Error::InvalidState)
            }
            _ => Ok(()),
        }
    }

    fn is_complete(&self) -> bool {
        self.roots.len() + 1 == self.members.len() && self.awaiting_confirm.is_empty()
    }

    /// Destroys the generation key and hands over the roots.
    fn release_roots(&mut self) -> Result<PairwiseRoots> {
        self.key.erase()?;
        PairwiseRoots::new(
            self.cluster,
            self.generation,
            self.id,
            std::mem::take(&mut self.roots),
        )
    }

    /// Completes establishment. Requires a root with every peer and key
    /// confirmation for every root this sensor encapsulated. The generation
    /// key is destroyed before the roots are returned. A sensor with
    /// committed keys finishes with
    /// [`finish_committed`](Self::finish_committed), which also destroys the
    /// seed the key came from.
    pub fn finish(mut self) -> Result<PairwiseRoots> {
        if self.committed.is_some() || !self.is_complete() {
            return Err(Error::InvalidState);
        }
        self.release_roots()
    }

    /// Completes an establishment begun with
    /// [`begin_committed`](Self::begin_committed). `keys` must be the chain
    /// instance it was begun on, the establishment must be the last one
    /// begun on that chain, and the generation must not have been retired.
    /// A device persists the chain's [`state`](CommittedMaskKeys::state)
    /// after this call and before it uses the roots, so that the seed of
    /// the finished generation does not outlive it in storage. The chain is moved past the generation and
    /// the generation key is destroyed before the roots are returned.
    pub fn finish_committed(mut self, keys: &mut CommittedMaskKeys) -> Result<PairwiseRoots> {
        // The chain must be the very one this establishment was begun on,
        // not another with the same commitment such as a restored copy.
        let same_chain = self
            .live
            .as_ref()
            .is_some_and(|(live, _, _)| Arc::ptr_eq(live, &keys.live));
        if !same_chain
            || keys.node() != self.id
            || self.committed != Some(keys.commitment())
            || keys.is_retired(self.generation)
            || !self.is_complete()
        {
            return Err(Error::InvalidState);
        }
        self.check_live()?;
        keys.retire(self.generation)?;
        self.release_roots()
    }
}

impl Drop for MaskKeySetup {
    fn drop(&mut self) {
        self.roots.values_mut().for_each(Seed::zeroize);
        let _ = self.key.erase();
    }
}

/// Bytes exchanged during one establishment, by direction and object.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaskKeySetupBytes {
    pub adverts: usize,
    pub bundles: usize,
    pub deliveries: usize,
    pub confirmations: usize,
}

impl MaskKeySetupBytes {
    /// Bytes the sensors transmit: advertisements, bundles, confirmations.
    pub fn uplink(&self) -> usize {
        self.adverts + self.bundles + self.confirmations
    }

    /// Bytes the relay forwards to a roster of `members` sensors: every
    /// advertisement to every other sensor, one delivery per pair, and one
    /// confirmation per pair.
    pub fn downlink(&self, members: usize) -> usize {
        self.adverts * members.saturating_sub(1) + self.deliveries + self.confirmations
    }
}

/// Runs a complete establishment for every sensor in `directory`, with all
/// messages passing through their wire encodings as a relay would carry
/// them. Returns each sensor's pairwise roots and the byte counts.
pub fn establish_pairwise_roots<I: AttestationSigner>(
    cluster: u8,
    generation: u32,
    directory: &PeerDirectory,
    identities: &BTreeMap<NodeId, I>,
) -> Result<(BTreeMap<NodeId, PairwiseRoots>, MaskKeySetupBytes)> {
    establish_pairwise_roots_committed(
        cluster,
        generation,
        directory,
        identities,
        &mut BTreeMap::new(),
    )
}

/// As [`establish_pairwise_roots`], for a cluster in which the sensors named
/// in `keys` advertise committed keys. A sensor absent from `keys` signs a
/// fresh key.
pub fn establish_pairwise_roots_committed<I: AttestationSigner>(
    cluster: u8,
    generation: u32,
    directory: &PeerDirectory,
    identities: &BTreeMap<NodeId, I>,
    keys: &mut BTreeMap<NodeId, CommittedMaskKeys>,
) -> Result<(BTreeMap<NodeId, PairwiseRoots>, MaskKeySetupBytes)> {
    let members = directory.members();
    if identities.keys().copied().collect::<BTreeSet<_>>() != members
        || !keys.keys().all(|id| members.contains(id))
    {
        return Err(Error::RosterMismatch);
    }
    let mut bytes = MaskKeySetupBytes::default();
    let mut setups = BTreeMap::new();
    let mut adverts = Vec::new();
    for (id, identity) in identities {
        let (setup, advert) = match keys.get_mut(id) {
            Some(keys) => MaskKeySetup::begin_committed(*id, cluster, generation, directory, keys)?,
            None => MaskKeySetup::begin(*id, cluster, generation, directory, identity)?,
        };
        let wire = advert.encode()?;
        bytes.adverts += wire.len();
        adverts.push(MaskKeyAdvert::decode(&wire)?);
        setups.insert(*id, setup);
    }
    for setup in setups.values_mut() {
        setup.accept_adverts(&adverts, directory)?;
    }
    let mut deliveries = Vec::new();
    for (id, identity) in identities {
        let bundle = setups
            .get_mut(id)
            .ok_or(Error::InvalidState)?
            .encapsulate(directory, identity)?;
        if bundle.entries.is_empty() {
            continue;
        }
        let wire = bundle.encode()?;
        bytes.bundles += wire.len();
        deliveries.extend(MaskKeyBundle::decode(&wire)?.deliveries());
    }
    let mut confirmations = Vec::new();
    for delivery in deliveries {
        let wire = delivery.encode()?;
        bytes.deliveries += wire.len();
        let delivery = MaskKeyDelivery::decode(&wire)?;
        let confirm = setups
            .get_mut(&delivery.recipient)
            .ok_or(Error::RosterMismatch)?
            .accept_delivery(&delivery, directory)?;
        let wire = confirm.encode();
        bytes.confirmations += wire.len();
        confirmations.push(MaskKeyConfirm::decode(&wire)?);
    }
    for confirm in confirmations {
        setups
            .get_mut(&confirm.recipient)
            .ok_or(Error::RosterMismatch)?
            .accept_confirm(&confirm)?;
    }
    let mut roots = BTreeMap::new();
    for (id, setup) in setups {
        let established = match keys.get_mut(&id) {
            Some(keys) => setup.finish_committed(keys)?,
            None => setup.finish()?,
        };
        roots.insert(id, established);
    }
    Ok((roots, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aggregation::{OsEntropy, SecAggNode, SecretKind, SurvivorRoster, unmask},
        merkle::{cluster_proof, issue_clustered_certificates, issue_merkle_certificates},
        pqc::{MlDsa44Identity, MlDsa65Identity},
        pqc_join::{issue_ml_dsa_certificate, unissued_certificate},
        shamir::Share,
    };

    struct Cluster {
        directory: PeerDirectory,
        identities: BTreeMap<NodeId, MlDsa44Identity>,
        certificates: Vec<DeviceCertificate>,
        authority: MlDsa65Identity,
    }

    fn cluster(ids: &[NodeId]) -> Cluster {
        let authority = MlDsa65Identity::generate();
        let identities: BTreeMap<NodeId, MlDsa44Identity> = ids
            .iter()
            .map(|id| (*id, MlDsa44Identity::generate()))
            .collect();
        let certificates: Vec<DeviceCertificate> = identities
            .iter()
            .map(|(id, identity)| {
                issue_ml_dsa_certificate(*id, DeviceRole::Sensor, 0, 100, identity, &authority)
            })
            .collect();
        let directory = PeerDirectory::verified(
            certificates.clone(),
            1,
            &BTreeSet::new(),
            &authority.verifier(),
        )
        .unwrap();
        Cluster {
            directory,
            identities,
            certificates,
            authority,
        }
    }

    type Setups = BTreeMap<NodeId, MaskKeySetup>;

    fn begin(cluster: &Cluster, generation: u32) -> (Setups, Vec<MaskKeyAdvert>) {
        let mut setups = BTreeMap::new();
        let mut adverts = Vec::new();
        for (id, identity) in &cluster.identities {
            let (setup, advert) =
                MaskKeySetup::begin(*id, 1, generation, &cluster.directory, identity).unwrap();
            setups.insert(*id, setup);
            adverts.push(advert);
        }
        (setups, adverts)
    }

    #[test]
    fn every_pair_establishes_one_shared_root() {
        let cluster = cluster(&[1, 2, 5, 9]);
        let (roots, bytes) =
            establish_pairwise_roots(1, 7, &cluster.directory, &cluster.identities).unwrap();
        assert_eq!(roots.len(), 4);
        let mut seen = BTreeSet::new();
        for (id, own) in &roots {
            assert_eq!(own.generation(), 7);
            assert_eq!(own.peers().len(), 3);
            for peer in own.peers() {
                let ours = *own_root(own, peer);
                let theirs = *own_root(&roots[&peer], *id);
                assert_eq!(ours, theirs, "pair ({id}, {peer}) disagrees");
                if *id < peer {
                    assert!(seen.insert(ours), "two pairs share a root");
                }
            }
        }
        assert_eq!(seen.len(), 6);
        // Four advertisements, three non-empty bundles, six ciphertexts.
        assert_eq!(bytes.adverts, 4 * (2 + 5 + 800 + 2 + 2_420));
        assert_eq!(bytes.confirmations, 6 * MaskKeyConfirm::ENCODED_BYTES);
        assert_eq!(bytes.bundles, 3 * (2 + 5 + 1 + 2 + 2_420) + 6 * (2 + 768));
        assert!(bytes.uplink() > 0 && bytes.deliveries > bytes.bundles);
        assert_eq!(
            bytes.downlink(4),
            3 * bytes.adverts + bytes.deliveries + bytes.confirmations
        );
    }

    fn own_root(roots: &PairwiseRoots, peer: NodeId) -> &Seed {
        // Test-only view of a root through the aggregation module's accessor.
        crate::aggregation::test_support::root_of(roots, peer)
    }

    #[test]
    fn established_roots_drive_a_private_aggregation_epoch() {
        let cluster = cluster(&[1, 2, 3, 4]);
        let (roots, _) =
            establish_pairwise_roots(1, 1, &cluster.directory, &cluster.identities).unwrap();
        let mut nodes: Vec<SecAggNode> = roots
            .into_values()
            .map(|roots| SecAggNode::new(roots, 3).unwrap())
            .collect();
        let mut rng = OsEntropy;
        let deals: BTreeMap<NodeId, _> = nodes
            .iter_mut()
            .map(|node| (node.id(), node.deal(1, &mut rng).unwrap()))
            .collect();
        let participants: BTreeSet<NodeId> = deals.keys().copied().collect();
        let mut submissions = Vec::new();
        for node in nodes.iter_mut() {
            for (dealer, deal) in &deals {
                if *dealer != node.id() {
                    node.receive_share(&deal.delivery_for(node.id()).unwrap())
                        .unwrap();
                }
            }
            let reading = [u32::from(node.id()) * 100, 7];
            submissions.push(node.mask(&participants, &reading).unwrap());
        }
        // Node 4 drops after masking.
        let roster = SurvivorRoster {
            context: deals[&1].context,
            participants: participants.clone(),
            survivors: [1, 2, 3].into(),
        };
        let mut echoes = Vec::new();
        for node in nodes.iter_mut().take(3) {
            echoes.extend(node.echo(&roster).unwrap());
        }
        let releases: Vec<_> = nodes
            .iter_mut()
            .take(3)
            .map(|node| node.release(&roster, &echoes).unwrap())
            .collect();
        let mut self_seeds = BTreeMap::new();
        for survivor in &roster.survivors {
            let shares: Vec<Share> = releases
                .iter()
                .map(|release| release.self_mask_shares[survivor].clone())
                .collect();
            self_seeds.insert(
                *survivor,
                deals[survivor]
                    .reconstruct(SecretKind::SelfMask, &shares)
                    .unwrap(),
            );
        }
        let shares: Vec<Share> = releases
            .iter()
            .map(|release| release.recovery_shares[&4].clone())
            .collect();
        let recovery = deals[&4]
            .reconstruct(SecretKind::Recovery, &shares)
            .unwrap();
        let pair_seeds: BTreeMap<(NodeId, NodeId), Seed> = roster
            .survivors
            .iter()
            .map(|survivor| {
                (
                    (*survivor, 4),
                    deals[&4].recovered_pair_seed(&recovery, *survivor).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            unmask(
                1,
                &participants,
                &submissions[..3],
                2,
                &self_seeds,
                &pair_seeds
            )
            .unwrap(),
            vec![600, 21]
        );
    }

    #[test]
    fn a_new_generation_yields_unrelated_roots() {
        let cluster = cluster(&[1, 2]);
        let (first, _) =
            establish_pairwise_roots(1, 1, &cluster.directory, &cluster.identities).unwrap();
        let (second, _) =
            establish_pairwise_roots(1, 2, &cluster.directory, &cluster.identities).unwrap();
        assert_ne!(own_root(&first[&1], 2), own_root(&second[&1], 2));
    }

    #[test]
    fn directory_rejects_revoked_wrong_role_forged_and_duplicate_certificates() {
        let cluster = cluster(&[1, 2, 3]);
        let verifier = cluster.authority.verifier();
        assert!(matches!(
            PeerDirectory::verified(
                cluster.certificates.clone(),
                1,
                &BTreeSet::from([2]),
                &verifier
            ),
            Err(Error::Authentication)
        ));
        let gateway = MlDsa65Identity::generate();
        let mut with_gateway = cluster.certificates.clone();
        with_gateway.push(issue_ml_dsa_certificate(
            9,
            DeviceRole::Gateway,
            0,
            100,
            &gateway,
            &cluster.authority,
        ));
        assert!(matches!(
            PeerDirectory::verified(with_gateway, 1, &BTreeSet::new(), &verifier),
            Err(Error::Authentication)
        ));
        let mut forged = cluster.certificates.clone();
        forged[0].device_id = 7;
        assert!(matches!(
            PeerDirectory::verified(forged, 1, &BTreeSet::new(), &verifier),
            Err(Error::Authentication)
        ));
        let mut duplicated = cluster.certificates.clone();
        duplicated.push(cluster.certificates[0].clone());
        assert!(matches!(
            PeerDirectory::verified(duplicated, 1, &BTreeSet::new(), &verifier),
            Err(Error::DuplicateId)
        ));
        assert!(
            PeerDirectory::verified(
                cluster.certificates[..1].to_vec(),
                1,
                &BTreeSet::new(),
                &verifier
            )
            .is_err()
        );
    }

    #[test]
    fn relay_cannot_substitute_an_advertised_key() {
        let cluster = cluster(&[1, 2, 3]);
        let (mut setups, mut adverts) = begin(&cluster, 1);
        // The relay replaces node 2's key with one it controls.
        let relay_key = MlKem512GenerationKey::generate();
        adverts[1].kem_public_key = relay_key.public_key_bytes().unwrap();
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_adverts(&adverts, &cluster.directory)
                .unwrap_err(),
            Error::Authentication
        );
        // Replaying node 2's advert from another generation also fails.
        let (_, other_generation) = begin(&cluster, 2);
        let mut replayed = adverts.clone();
        replayed[1] = other_generation[1].clone();
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_adverts(&replayed, &cluster.directory)
                .unwrap_err(),
            Error::RosterMismatch
        );
    }

    #[test]
    fn relay_cannot_withhold_or_duplicate_an_advertisement() {
        let cluster = cluster(&[1, 2, 3]);
        let (mut setups, adverts) = begin(&cluster, 1);
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_adverts(&adverts[..2], &cluster.directory)
                .unwrap_err(),
            Error::RosterMismatch
        );
        let mut duplicated = adverts.clone();
        duplicated.push(adverts[1].clone());
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_adverts(&duplicated, &cluster.directory)
                .unwrap_err(),
            Error::DuplicateId
        );
        // Encapsulation is impossible before the adverts are accepted.
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .encapsulate(&cluster.directory, &cluster.identities[&1])
                .unwrap_err(),
            Error::InvalidState
        );
    }

    #[test]
    fn relay_cannot_substitute_a_ciphertext() {
        let cluster = cluster(&[1, 2, 3]);
        let (mut setups, adverts) = begin(&cluster, 1);
        for setup in setups.values_mut() {
            setup.accept_adverts(&adverts, &cluster.directory).unwrap();
        }
        let bundle = setups
            .get_mut(&1)
            .unwrap()
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        let deliveries = bundle.deliveries();
        // The relay encapsulates to node 3 itself and swaps the ciphertext,
        // hoping to share a root with node 3 in node 1's name.
        let (relay_ciphertext, _) = ml_kem_512_encapsulate(&adverts[2].kem_public_key).unwrap();
        let mut swapped = deliveries[1].clone();
        swapped.ciphertext = relay_ciphertext.clone();
        assert_eq!(
            setups
                .get_mut(&3)
                .unwrap()
                .accept_delivery(&swapped, &cluster.directory)
                .unwrap_err(),
            Error::Authentication
        );
        // Fixing up the digest list breaks node 1's signature.
        swapped.digests[1].1 = ciphertext_digest(&relay_ciphertext);
        assert_eq!(
            setups
                .get_mut(&3)
                .unwrap()
                .accept_delivery(&swapped, &cluster.directory)
                .unwrap_err(),
            Error::Authentication
        );
        // A delivery for node 2 cannot be redirected to node 3.
        let mut redirected = deliveries[0].clone();
        redirected.recipient = 3;
        assert_eq!(
            setups
                .get_mut(&3)
                .unwrap()
                .accept_delivery(&redirected, &cluster.directory)
                .unwrap_err(),
            Error::Authentication
        );
        // The genuine delivery is accepted exactly once.
        let confirm = setups
            .get_mut(&3)
            .unwrap()
            .accept_delivery(&deliveries[1], &cluster.directory)
            .unwrap();
        assert_eq!(
            setups
                .get_mut(&3)
                .unwrap()
                .accept_delivery(&deliveries[1], &cluster.directory)
                .unwrap_err(),
            Error::DuplicateId
        );
        // A forged confirmation is rejected; the genuine one is accepted.
        let mut forged = confirm;
        forged.tag[0] ^= 1;
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_confirm(&forged)
                .unwrap_err(),
            Error::Authentication
        );
        setups
            .get_mut(&1)
            .unwrap()
            .accept_confirm(&confirm)
            .unwrap();
    }

    #[test]
    fn inconsistent_advert_views_are_detected() {
        // The relay shows node 3 a different (validly signed) key for node 2
        // than it shows node 1. Node 1's bundle signature covers its own view
        // of the advertised keys, so node 3 rejects the delivery.
        let cluster = cluster(&[1, 2, 3]);
        let (mut setups, adverts) = begin(&cluster, 1);
        let (_, second_run) = begin(&cluster, 1);
        let mut other_view = adverts.clone();
        other_view[1] = second_run[1].clone();
        other_view[2] = adverts[2].clone();
        setups
            .get_mut(&1)
            .unwrap()
            .accept_adverts(&adverts, &cluster.directory)
            .unwrap();
        setups
            .get_mut(&3)
            .unwrap()
            .accept_adverts(&other_view, &cluster.directory)
            .unwrap();
        let bundle = setups
            .get_mut(&1)
            .unwrap()
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        assert_eq!(
            setups
                .get_mut(&3)
                .unwrap()
                .accept_delivery(&bundle.deliveries()[1], &cluster.directory)
                .unwrap_err(),
            Error::Authentication
        );
    }

    #[test]
    fn establishment_cannot_finish_without_every_root_and_confirmation() {
        let cluster = cluster(&[1, 2]);
        let (mut setups, adverts) = begin(&cluster, 1);
        for setup in setups.values_mut() {
            setup.accept_adverts(&adverts, &cluster.directory).unwrap();
        }
        let mut first = setups.remove(&1).unwrap();
        let second = setups.remove(&2).unwrap();
        // Node 2 has no root yet.
        assert!(matches!(second.finish(), Err(Error::InvalidState)));
        // Node 1 has a root but no confirmation.
        first
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        assert_eq!(
            first
                .encapsulate(&cluster.directory, &cluster.identities[&1])
                .unwrap_err(),
            Error::InvalidState
        );
        assert!(matches!(first.finish(), Err(Error::InvalidState)));
    }

    #[test]
    fn wire_objects_round_trip() {
        let cluster = cluster(&[1, 2, 3]);
        let (mut setups, adverts) = begin(&cluster, 1);
        let wire = adverts[0].encode().unwrap();
        assert_eq!(wire.len(), 3_229);
        assert_eq!(MaskKeyAdvert::decode(&wire).unwrap(), adverts[0]);
        assert!(MaskKeyAdvert::decode(&wire[..wire.len() - 1]).is_err());
        for setup in setups.values_mut() {
            setup.accept_adverts(&adverts, &cluster.directory).unwrap();
        }
        let bundle = setups
            .get_mut(&1)
            .unwrap()
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        assert_eq!(
            MaskKeyBundle::decode(&bundle.encode().unwrap()).unwrap(),
            bundle
        );
        let delivery = bundle.deliveries().remove(0);
        let wire = delivery.encode().unwrap();
        assert_eq!(wire.len(), 2 + 2 + 5 + 768 + 1 + 2 * 34 + 2 + 2_420);
        assert_eq!(MaskKeyDelivery::decode(&wire).unwrap(), delivery);
        let confirm = setups
            .get_mut(&2)
            .unwrap()
            .accept_delivery(&delivery, &cluster.directory)
            .unwrap();
        assert_eq!(MaskKeyConfirm::decode(&confirm.encode()).unwrap(), confirm);
    }

    struct Committed {
        directory: PeerDirectory,
        identities: BTreeMap<NodeId, MlDsa44Identity>,
        keys: BTreeMap<NodeId, CommittedMaskKeys>,
        certificates: Vec<DeviceCertificate>,
        anchor: crate::merkle::MerkleAnchor,
    }

    /// A batch certified under one Merkle anchor, in which the sensors of
    /// `committed` carry a commitment to eight generation keys.
    fn committed_cluster(ids: &[NodeId], committed: &[NodeId], first_generation: u32) -> Committed {
        let identities: BTreeMap<NodeId, MlDsa44Identity> = ids
            .iter()
            .map(|id| (*id, MlDsa44Identity::generate()))
            .collect();
        let keys: BTreeMap<NodeId, CommittedMaskKeys> = committed
            .iter()
            .map(|id| {
                (
                    *id,
                    CommittedMaskKeys::generate(*id, first_generation, 3).unwrap(),
                )
            })
            .collect();
        let mut certificates: Vec<DeviceCertificate> = identities
            .iter()
            .map(|(id, identity)| {
                unissued_certificate(
                    *id,
                    DeviceRole::Sensor,
                    0,
                    100,
                    identity,
                    keys.get(id).map(CommittedMaskKeys::commitment),
                )
            })
            .collect();
        let anchor = issue_merkle_certificates(4, &mut certificates).unwrap();
        let directory =
            PeerDirectory::verified(certificates.clone(), 1, &BTreeSet::new(), &anchor).unwrap();
        Committed {
            directory,
            identities,
            keys,
            certificates,
            anchor,
        }
    }

    fn assert_pairs_agree(roots: &BTreeMap<NodeId, PairwiseRoots>) {
        let mut seen = BTreeSet::new();
        for (id, own) in roots {
            assert_eq!(own.peers().len(), roots.len() - 1);
            for peer in own.peers() {
                let ours = *own_root(own, peer);
                assert_eq!(ours, *own_root(&roots[&peer], *id), "pair ({id}, {peer})");
                if *id < peer {
                    assert!(seen.insert(ours), "two pairs share a root");
                }
            }
        }
    }

    #[test]
    fn committed_keys_follow_their_seed_and_verify_under_their_commitment() {
        let mut keys = CommittedMaskKeys::from_seed(5, 100, 3, [7; 32]).unwrap();
        let again = CommittedMaskKeys::from_seed(5, 100, 3, [7; 32]).unwrap();
        let commitment = keys.commitment();
        assert_eq!(commitment, again.commitment());
        assert_eq!((commitment.first_generation, commitment.height), (100, 3));
        // The sensor, the first generation and the seed are all bound.
        for other in [
            CommittedMaskKeys::from_seed(6, 100, 3, [7; 32]).unwrap(),
            CommittedMaskKeys::from_seed(5, 101, 3, [7; 32]).unwrap(),
            CommittedMaskKeys::from_seed(5, 100, 3, [8; 32]).unwrap(),
        ] {
            assert_ne!(other.commitment().root, commitment.root);
        }
        assert_eq!(keys.remaining(), 8);
        let mut public_keys = BTreeSet::new();
        for generation in 100..108 {
            let (key, path) = keys.key(generation).unwrap();
            let public = key.public_key_bytes().unwrap();
            assert!(commitment.verify(5, generation, &public, &path));
            assert!(!commitment.verify(5, generation ^ 1, &public, &path));
            // Asking again gives the same key.
            let (same, _) = keys.key(generation).unwrap();
            assert_eq!(same.public_key_bytes().unwrap(), public);
            assert!(public_keys.insert(public));
        }
        assert!(keys.key(99).is_err());
        assert!(keys.key(108).is_err());
        assert!(CommittedMaskKeys::from_seed(0, 1, 3, [1; 32]).is_err());
        assert!(CommittedMaskKeys::from_seed(65, 1, 3, [1; 32]).is_err());
        assert!(CommittedMaskKeys::from_seed(1, 1, 0, [1; 32]).is_err());
        assert!(CommittedMaskKeys::from_seed(1, u32::MAX - 6, 3, [1; 32]).is_err());
        assert!(CommittedMaskKeys::from_seed(1, u32::MAX - 7, 3, [1; 32]).is_ok());
    }

    #[test]
    fn a_retired_generation_key_cannot_be_rebuilt() {
        let mut keys = CommittedMaskKeys::from_seed(5, 100, 3, [7; 32]).unwrap();
        let first_seed = keys.seed;
        let (key, _) = keys.key(102).unwrap();
        let public = key.public_key_bytes().unwrap();
        // Moving to generation 102 destroyed the seeds of 100 and 101.
        assert_eq!(keys.remaining(), 6);
        assert_ne!(keys.seed, first_seed);
        assert_eq!(keys.key(100).err(), Some(Error::InvalidState));
        assert_eq!(keys.key(101).err(), Some(Error::InvalidState));
        let seed_of_102 = keys.seed;
        keys.retire(102).unwrap();
        assert_eq!(keys.remaining(), 5);
        assert_ne!(keys.seed, seed_of_102);
        assert_eq!(keys.key(102).err(), Some(Error::InvalidState));
        // Retiring again, or an earlier generation, changes nothing.
        let seed_of_103 = keys.seed;
        keys.retire(102).unwrap();
        keys.retire(100).unwrap();
        assert_eq!(keys.seed, seed_of_103);
        assert_eq!(keys.remaining(), 5);
        assert!(keys.retire(99).is_err());
        assert!(keys.retire(108).is_err());
        // The chain is what the seed says it is: the same seed, walked
        // again, gives the same later key and not the retired one.
        let mut replay = CommittedMaskKeys::from_seed(5, 100, 3, [7; 32]).unwrap();
        let (later, _) = keys.key(103).unwrap();
        let (expected, _) = replay.key(103).unwrap();
        assert_eq!(
            later.public_key_bytes().unwrap(),
            expected.public_key_bytes().unwrap()
        );
        assert_ne!(later.public_key_bytes().unwrap(), public);
        // The last generation retires into an exhausted chain.
        keys.retire(107).unwrap();
        assert_eq!(keys.remaining(), 0);
        assert!(keys.key(107).is_err());
    }

    #[test]
    fn a_committed_cluster_establishes_roots_without_signing_an_advertisement() {
        let mut cluster = committed_cluster(&[1, 2, 5, 9], &[1, 2, 5, 9], 7);
        let (roots, bytes) = establish_pairwise_roots_committed(
            1,
            7,
            &cluster.directory,
            &cluster.identities,
            &mut cluster.keys,
        )
        .unwrap();
        assert_pairs_agree(&roots);
        // An advertisement carries the value drawn for the attempt and a
        // path of three siblings in place of a 2,420-byte signature.
        // Bundles are signed as before.
        assert_eq!(bytes.adverts, 4 * (2 + 5 + 800 + 2 + 16 + 3 * 32));
        assert_eq!(bytes.bundles, 3 * (2 + 5 + 1 + 2 + 2_420) + 6 * (2 + 768));
        assert_eq!(bytes.confirmations, 6 * MaskKeyConfirm::ENCODED_BYTES);
        // Every sensor's chain has moved past the generation.
        for keys in cluster.keys.values_mut() {
            assert_eq!(keys.remaining(), 7);
            assert_eq!(keys.key(7).err(), Some(Error::InvalidState));
        }
        // The next generation gives unrelated roots.
        let (next, _) = establish_pairwise_roots_committed(
            1,
            8,
            &cluster.directory,
            &cluster.identities,
            &mut cluster.keys,
        )
        .unwrap();
        assert_pairs_agree(&next);
        assert_ne!(own_root(&roots[&1], 2), own_root(&next[&1], 2));
        // A generation outside the committed window has no key.
        assert!(
            establish_pairwise_roots_committed(
                1,
                15,
                &cluster.directory,
                &cluster.identities,
                &mut cluster.keys,
            )
            .is_err()
        );
    }

    #[test]
    fn committed_and_signing_sensors_establish_roots_together() {
        let mut cluster = committed_cluster(&[1, 2, 3, 4], &[2, 4], 1);
        let (roots, bytes) = establish_pairwise_roots_committed(
            1,
            1,
            &cluster.directory,
            &cluster.identities,
            &mut cluster.keys,
        )
        .unwrap();
        assert_pairs_agree(&roots);
        assert_eq!(
            bytes.adverts,
            2 * (2 + 5 + 800 + 2 + 2_420) + 2 * (2 + 5 + 800 + 2 + 16 + 3 * 32)
        );
        // A commitment does not depend on how the authority certifies: the
        // same holds under an ML-DSA-65 authority.
        let authority = MlDsa65Identity::generate();
        let mut keys = BTreeMap::from([(2, CommittedMaskKeys::generate(2, 1, 3).unwrap())]);
        let identities: BTreeMap<NodeId, MlDsa44Identity> = (1..=3)
            .map(|id| (id, MlDsa44Identity::generate()))
            .collect();
        let certificates = identities.iter().map(|(id, identity)| {
            let mut certificate = unissued_certificate(
                *id,
                DeviceRole::Sensor,
                0,
                100,
                identity,
                keys.get(id).map(CommittedMaskKeys::commitment),
            );
            certificate.issue(&authority);
            certificate
        });
        let directory =
            PeerDirectory::verified(certificates, 1, &BTreeSet::new(), &authority.verifier())
                .unwrap();
        let (roots, _) =
            establish_pairwise_roots_committed(1, 1, &directory, &identities, &mut keys).unwrap();
        assert_pairs_agree(&roots);
    }

    /// The certificate decides how a sensor's key is authenticated. A key
    /// the sensor signs with its own identity is refused if the certificate
    /// commits its keys, so a relay, or the sensor itself, cannot fall back
    /// to a fresh key.
    #[test]
    fn a_committed_sensor_cannot_advertise_a_signed_key() {
        let mut cluster = committed_cluster(&[1, 2, 3], &[1, 2, 3], 1);
        assert!(matches!(
            MaskKeySetup::begin(2, 1, 1, &cluster.directory, &cluster.identities[&2]),
            Err(Error::InvalidConfig(_))
        ));
        let mut setups = BTreeMap::new();
        let mut adverts = Vec::new();
        for (id, keys) in cluster.keys.iter_mut() {
            let (setup, advert) =
                MaskKeySetup::begin_committed(*id, 1, 1, &cluster.directory, keys).unwrap();
            setups.insert(*id, setup);
            adverts.push(advert);
        }
        let mut signed = adverts.clone();
        signed[1].kem_public_key = MlKem512GenerationKey::generate()
            .public_key_bytes()
            .unwrap();
        signed[1].signature = cluster.identities[&2].sign(&signed[1].signing_bytes());
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_adverts(&signed, &cluster.directory),
            Err(Error::Authentication)
        );
        // The committed key itself, signed, is refused as well: the field
        // must hold the path.
        let mut signed = adverts.clone();
        signed[1].signature = cluster.identities[&2].sign(&signed[1].signing_bytes());
        assert_eq!(
            setups
                .get_mut(&1)
                .unwrap()
                .accept_adverts(&signed, &cluster.directory),
            Err(Error::Authentication)
        );
        setups
            .get_mut(&1)
            .unwrap()
            .accept_adverts(&adverts, &cluster.directory)
            .unwrap();
    }

    #[test]
    fn a_committed_key_is_accepted_for_its_own_sensor_and_generation_only() {
        let mut cluster = committed_cluster(&[1, 2, 3], &[1, 2, 3], 1);
        let mut adverts = BTreeMap::new();
        let mut later = BTreeMap::new();
        let mut setups = BTreeMap::new();
        // Each sensor's key and path for generation 2, taken from a copy of
        // its chain so that the real chain stays at generation 1.
        for (id, keys) in cluster.keys.iter_mut() {
            let (setup, advert) =
                MaskKeySetup::begin_committed(*id, 1, 1, &cluster.directory, keys).unwrap();
            setups.insert(*id, setup);
            adverts.insert(*id, advert);
            let mut ahead =
                CommittedMaskKeys::from_seed(*id, keys.first_generation, 3, keys.seed).unwrap();
            let (key, path) = ahead.key(2).unwrap();
            let mut evidence = vec![0x77; ATTEMPT_NONCE_BYTES];
            evidence.extend_from_slice(&path);
            later.insert(*id, (key.public_key_bytes().unwrap(), evidence));
        }
        let try_with = |change: &dyn Fn(&mut MaskKeyAdvert)| {
            let mut cluster_keys = CommittedMaskKeys::from_seed(
                1,
                cluster.keys[&1].first_generation,
                3,
                cluster.keys[&1].seed,
            )
            .unwrap();
            let (mut setup, own) =
                MaskKeySetup::begin_committed(1, 1, 1, &cluster.directory, &mut cluster_keys)
                    .unwrap();
            let mut all: Vec<MaskKeyAdvert> = adverts.values().cloned().collect();
            // This attempt's own advertisement, with the value drawn for it.
            all[0] = own;
            change(&mut all[1]);
            setup.accept_adverts(&all, &cluster.directory)
        };
        try_with(&|_| {}).unwrap();
        // The sensor's own key of the next generation, with its own path.
        assert_eq!(
            try_with(&|advert| {
                advert.kem_public_key = later[&2].0.clone();
                advert.signature = later[&2].1.clone();
            }),
            Err(Error::Authentication)
        );
        // Another sensor's key and path for this generation.
        assert_eq!(
            try_with(&|advert| {
                advert.kem_public_key = adverts[&3].kem_public_key.clone();
                advert.signature = adverts[&3].signature.clone();
            }),
            Err(Error::Authentication)
        );
        // A substituted key, a changed path, a path of another length.
        assert_eq!(
            try_with(&|advert| {
                advert.kem_public_key = MlKem512GenerationKey::generate()
                    .public_key_bytes()
                    .unwrap();
            }),
            Err(Error::Authentication)
        );
        assert_eq!(
            try_with(&|advert| advert.signature[40] ^= 1),
            Err(Error::Authentication)
        );
        assert_eq!(
            try_with(&|advert| advert.signature.truncate(ATTEMPT_NONCE_BYTES + 64)),
            Err(Error::Authentication)
        );
        // The path without the value drawn for the attempt, and too few
        // bytes to hold that value.
        assert_eq!(
            try_with(&|advert| {
                advert.signature.drain(..ATTEMPT_NONCE_BYTES);
            }),
            Err(Error::Authentication)
        );
        assert_eq!(
            try_with(&|advert| advert.signature.truncate(ATTEMPT_NONCE_BYTES - 1)),
            Err(Error::Authentication)
        );
        // The drawn value alone is not authenticated when the key is
        // accepted; it takes effect through the digest of the set.
        try_with(&|advert| advert.signature[0] ^= 1).unwrap();
        assert_eq!(
            try_with(&|advert| advert.signature.clear()),
            Err(Error::Authentication)
        );
    }

    #[test]
    fn a_failed_establishment_keeps_the_key_and_a_finished_one_destroys_it() {
        let mut cluster = committed_cluster(&[1, 2], &[1, 2], 4);
        let keys = cluster.keys.get_mut(&1).unwrap();
        let (abandoned, first) =
            MaskKeySetup::begin_committed(1, 1, 4, &cluster.directory, keys).unwrap();
        // A committed establishment cannot be finished as a signed one, and
        // neither call finishes an incomplete one.
        assert_eq!(abandoned.finish().err(), Some(Error::InvalidState));
        let (incomplete, _) =
            MaskKeySetup::begin_committed(1, 1, 4, &cluster.directory, keys).unwrap();
        assert_eq!(
            incomplete.finish_committed(keys).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(keys.remaining(), 8);
        // Another attempt advertises the same key with its path and another
        // drawn value.
        let (_, second) = MaskKeySetup::begin_committed(1, 1, 4, &cluster.directory, keys).unwrap();
        assert_eq!(second.kem_public_key, first.kem_public_key);
        assert_eq!(
            second.signature[ATTEMPT_NONCE_BYTES..],
            first.signature[ATTEMPT_NONCE_BYTES..]
        );
        assert_ne!(
            second.signature[..ATTEMPT_NONCE_BYTES],
            first.signature[..ATTEMPT_NONCE_BYTES]
        );
        let mut keys = std::mem::take(&mut cluster.keys);
        let before = keys.get_mut(&1).unwrap().seed;
        let (_, bytes) = establish_pairwise_roots_committed(
            1,
            4,
            &cluster.directory,
            &cluster.identities,
            &mut keys,
        )
        .unwrap();
        assert!(bytes.adverts > 0);
        let chain = keys.get_mut(&1).unwrap();
        assert_ne!(chain.seed, before);
        assert_eq!(chain.remaining(), 7);
        assert_eq!(
            MaskKeySetup::begin_committed(1, 1, 4, &cluster.directory, chain).err(),
            Some(Error::InvalidState)
        );
        let (_, next) = MaskKeySetup::begin_committed(1, 1, 5, &cluster.directory, chain).unwrap();
        assert_ne!(next.kem_public_key, first.kem_public_key);
        // The first attempt's key was the committed key of generation 4.
        let commitment = cluster.certificates[0].key_commitment.unwrap();
        assert!(commitment.verify(
            1,
            4,
            &first.kem_public_key,
            &first.signature[ATTEMPT_NONCE_BYTES..]
        ));
    }

    /// Sensors 1 and 2 of `cluster`, taken through every message of an
    /// establishment for `generation` and left complete and unfinished.
    fn complete_pair(cluster: &mut Committed, generation: u32) -> (MaskKeySetup, MaskKeySetup) {
        let mut begin = |id: NodeId| match cluster.keys.get_mut(&id) {
            Some(keys) => {
                MaskKeySetup::begin_committed(id, 1, generation, &cluster.directory, keys).unwrap()
            }
            None => MaskKeySetup::begin(
                id,
                1,
                generation,
                &cluster.directory,
                &cluster.identities[&id],
            )
            .unwrap(),
        };
        let (mut one, advert_one) = begin(1);
        let (mut two, advert_two) = begin(2);
        let adverts = [advert_one, advert_two];
        one.accept_adverts(&adverts, &cluster.directory).unwrap();
        two.accept_adverts(&adverts, &cluster.directory).unwrap();
        let bundle = one
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        let confirm = two
            .accept_delivery(&bundle.deliveries()[0], &cluster.directory)
            .unwrap();
        one.accept_confirm(&confirm).unwrap();
        assert!(one.is_complete() && two.is_complete());
        (one, two)
    }

    /// A complete establishment yields its roots only through the call that
    /// matches how it began, and a committed one only with its own sensor's
    /// chain, which it then moves on.
    #[test]
    fn a_complete_establishment_finishes_only_the_way_it_began() {
        // Sensor 1 commits its keys and sensor 2 signs.
        let mut cluster = committed_cluster(&[1, 2], &[1], 4);
        let mut chain_of_two = CommittedMaskKeys::generate(2, 4, 3).unwrap();

        // A committed establishment is not finished as a signed one: that
        // would leave the seed, and with it the key, in place.
        let (one, two) = complete_pair(&mut cluster, 4);
        assert_eq!(one.finish().err(), Some(Error::InvalidState));
        assert_eq!(cluster.keys[&1].remaining(), 8);
        // A signed one is not finished with a chain.
        assert_eq!(
            two.finish_committed(&mut chain_of_two).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(chain_of_two.remaining(), 8);

        // Nor a committed one with another sensor's chain.
        let (one, two) = complete_pair(&mut cluster, 4);
        assert_eq!(
            one.finish_committed(&mut chain_of_two).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(chain_of_two.remaining(), 8);
        assert_eq!(cluster.keys[&1].remaining(), 8);
        drop(two);

        // The matching calls succeed, the roots agree and the chain moves.
        let (one, two) = complete_pair(&mut cluster, 4);
        let roots_of_one = one
            .finish_committed(cluster.keys.get_mut(&1).unwrap())
            .unwrap();
        let roots_of_two = two.finish().unwrap();
        assert_eq!(own_root(&roots_of_one, 2), own_root(&roots_of_two, 1));
        assert_eq!(cluster.keys[&1].remaining(), 7);
        assert!(cluster.keys.get_mut(&1).unwrap().key(4).is_err());
    }

    #[test]
    fn committed_keys_must_be_the_ones_the_certificate_names() {
        let mut cluster = committed_cluster(&[1, 2, 3], &[1, 2], 1);
        // Another chain for the same sensor.
        let mut other = CommittedMaskKeys::generate(1, 1, 3).unwrap();
        assert_eq!(
            MaskKeySetup::begin_committed(1, 1, 1, &cluster.directory, &mut other).err(),
            Some(Error::Authentication)
        );
        // Another sensor's chain, and a sensor without a commitment.
        let keys_of_two = cluster.keys.get_mut(&2).unwrap();
        assert_eq!(
            MaskKeySetup::begin_committed(1, 1, 1, &cluster.directory, keys_of_two).err(),
            Some(Error::Authentication)
        );
        let mut unbound = CommittedMaskKeys::generate(3, 1, 3).unwrap();
        assert_eq!(
            MaskKeySetup::begin_committed(3, 1, 1, &cluster.directory, &mut unbound).err(),
            Some(Error::Authentication)
        );
        // A setup is finished with its own sensor's chain only.
        let (setup, _) = MaskKeySetup::begin_committed(
            1,
            1,
            1,
            &cluster.directory,
            cluster.keys.get_mut(&1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            setup
                .finish_committed(cluster.keys.get_mut(&2).unwrap())
                .err(),
            Some(Error::InvalidState)
        );
        // Keys offered for a sensor outside the roster are refused.
        let mut stray = BTreeMap::from([(9, CommittedMaskKeys::generate(9, 1, 3).unwrap())]);
        assert_eq!(
            establish_pairwise_roots_committed(
                1,
                1,
                &cluster.directory,
                &cluster.identities,
                &mut stray
            )
            .err(),
            Some(Error::RosterMismatch)
        );
    }

    #[test]
    fn a_certificate_with_a_commitment_round_trips_and_binds_it() {
        let cluster = committed_cluster(&[1, 2], &[1], 1);
        let with = &cluster.certificates[0];
        let without = &cluster.certificates[1];
        let wire = with.encode().unwrap();
        assert_eq!(
            wire.len(),
            without.encode().unwrap().len() + KeyCommitment::ENCODED_BYTES
        );
        assert_eq!(&DeviceCertificate::decode(&wire).unwrap(), with);
        assert!(DeviceCertificate::decode(&wire[..wire.len() - 1]).is_err());
        let mut longer = wire.clone();
        longer.push(0);
        assert!(DeviceCertificate::decode(&longer).is_err());
        // The authority certified the commitment: changing or removing it,
        // or adding one, breaks the certificate.
        let verify = |certificate: &DeviceCertificate| {
            certificate.verify(DeviceRole::Sensor, 1, &BTreeSet::new(), &cluster.anchor)
        };
        verify(with).unwrap();
        verify(without).unwrap();
        let mut changed = with.clone();
        changed.key_commitment.as_mut().unwrap().root[0] ^= 1;
        assert_eq!(verify(&changed), Err(Error::Authentication));
        let mut moved = with.clone();
        moved.key_commitment.as_mut().unwrap().first_generation += 1;
        assert_eq!(verify(&moved), Err(Error::Authentication));
        let mut removed = with.clone();
        removed.key_commitment = None;
        assert_eq!(verify(&removed), Err(Error::Authentication));
        let mut added = without.clone();
        added.key_commitment = with.key_commitment;
        assert_eq!(verify(&added), Err(Error::Authentication));
        // Only a sensor's certificate may carry one.
        let mut gateway = with.clone();
        gateway.role = DeviceRole::Gateway;
        assert!(gateway.encode().is_err());
        let mut forged = wire.clone();
        forged[2] = DeviceRole::Gateway as u8;
        assert!(DeviceCertificate::decode(&forged).is_err());
    }

    /// A relay replays to a committed sensor what its peer sent in an
    /// attempt that was abandoned. The sensor's key is the same, but the
    /// value it drew for the new attempt is in the digest a bundle
    /// signature must cover, so the old bundle is refused and the sensor
    /// cannot finish, and so cannot retire the generation, on its own.
    #[test]
    fn a_bundle_of_an_abandoned_attempt_is_refused_by_a_committed_sensor() {
        let mut cluster = committed_cluster(&[1, 2], &[1, 2], 4);
        let (one, advert_one) = MaskKeySetup::begin_committed(
            1,
            1,
            4,
            &cluster.directory,
            cluster.keys.get_mut(&1).unwrap(),
        )
        .unwrap();
        let (two, advert_two) = MaskKeySetup::begin_committed(
            2,
            1,
            4,
            &cluster.directory,
            cluster.keys.get_mut(&2).unwrap(),
        )
        .unwrap();
        let mut one = one;
        one.accept_adverts(&[advert_one.clone(), advert_two], &cluster.directory)
            .unwrap();
        let old_bundle = one
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        drop((one, two));
        // Sensor 2 begins again. Sensor 1 is silent; the relay replays its
        // advertisement and its bundle.
        let (mut two, again) = MaskKeySetup::begin_committed(
            2,
            1,
            4,
            &cluster.directory,
            cluster.keys.get_mut(&2).unwrap(),
        )
        .unwrap();
        two.accept_adverts(&[advert_one, again], &cluster.directory)
            .unwrap();
        assert_eq!(
            two.accept_delivery(&old_bundle.deliveries()[0], &cluster.directory)
                .err(),
            Some(Error::Authentication)
        );
        assert_eq!(
            two.finish_committed(cluster.keys.get_mut(&2).unwrap())
                .err(),
            Some(Error::InvalidState)
        );
        assert_eq!(cluster.keys[&2].remaining(), 8);
    }

    /// A committed establishment finishes only with the chain instance it
    /// was begun on, and only while it is the last one begun on it.
    #[test]
    fn finish_is_bound_to_the_chain_and_to_one_establishment() {
        let mut cluster = committed_cluster(&[1, 2], &[1], 4);
        // Another chain for the same sensor.
        let mut other = CommittedMaskKeys::generate(1, 4, 3).unwrap();
        let (one, _) = complete_pair(&mut cluster, 4);
        assert_eq!(
            one.finish_committed(&mut other).err(),
            Some(Error::InvalidState)
        );
        // A copy of the right chain, restored from its state: retiring the
        // copy would leave the original able to rebuild the key.
        let (position, seed, leaves) = cluster.keys[&1].state();
        let mut copy = CommittedMaskKeys::resume(1, 4, 3, position, seed, leaves).unwrap();
        assert_eq!(copy.commitment(), cluster.keys[&1].commitment());
        let (one, _) = complete_pair(&mut cluster, 4);
        assert_eq!(
            one.finish_committed(&mut copy).err(),
            Some(Error::InvalidState)
        );
        assert!(!copy.is_retired(4) && !cluster.keys[&1].is_retired(4));
        // Two complete establishments of generation 4. Beginning the second
        // made the first stale: it yields nothing, and the second retires
        // the generation.
        let (first, _) = complete_pair(&mut cluster, 4);
        let (second, _) = complete_pair(&mut cluster, 4);
        let chain = cluster.keys.get_mut(&1).unwrap();
        assert_eq!(
            first.finish_committed(chain).err(),
            Some(Error::InvalidState)
        );
        assert!(!chain.is_retired(4));
        second.finish_committed(chain).unwrap();
        assert!(chain.is_retired(4) && !chain.is_retired(5));
        assert!(chain.is_retired(3) && chain.is_retired(12));
        assert_eq!(chain.remaining(), 7);
    }

    /// An establishment holds a generation key of its own. Once a later one
    /// is begun on the chain, or the generation is retired, it can no
    /// longer decapsulate, encapsulate or confirm with it.
    #[test]
    fn a_stale_establishment_cannot_use_its_key() {
        let mut cluster = committed_cluster(&[1, 2], &[1, 2], 4);
        let begin = |cluster: &mut Committed, id: NodeId| {
            MaskKeySetup::begin_committed(
                id,
                1,
                4,
                &cluster.directory,
                cluster.keys.get_mut(&id).unwrap(),
            )
            .unwrap()
        };
        let (mut one, advert_one) = begin(&mut cluster, 1);
        let (mut two, advert_two) = begin(&mut cluster, 2);
        let adverts = [advert_one, advert_two];
        one.accept_adverts(&adverts, &cluster.directory).unwrap();
        two.accept_adverts(&adverts, &cluster.directory).unwrap();
        let bundle = one
            .encapsulate(&cluster.directory, &cluster.identities[&1])
            .unwrap();
        let delivery = bundle.deliveries().remove(0);
        // Sensor 2 begins again: its earlier establishment is stale.
        let (mut newer, _) = begin(&mut cluster, 2);
        assert_eq!(
            two.accept_delivery(&delivery, &cluster.directory).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(
            two.accept_adverts(&adverts, &cluster.directory).err(),
            Some(Error::InvalidState)
        );
        // The newer one works until its generation is retired from under it.
        newer.accept_adverts(&adverts, &cluster.directory).err();
        cluster.keys.get_mut(&2).unwrap().retire(4).unwrap();
        assert_eq!(
            newer.accept_delivery(&delivery, &cluster.directory).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(
            newer
                .encapsulate(&cluster.directory, &cluster.identities[&2])
                .err(),
            Some(Error::InvalidState)
        );
        // A signing sensor's establishment is not affected by any of this.
        let signing = committed_cluster(&[1, 2], &[], 4);
        let (mut plain, advert) =
            MaskKeySetup::begin(1, 1, 4, &signing.directory, &signing.identities[&1]).unwrap();
        assert_eq!(
            plain.accept_adverts(&[advert], &signing.directory).err(),
            Some(Error::RosterMismatch)
        );
    }

    /// A device restores its chain from the current seed, its position and
    /// the public leaves. The restored chain gives the same keys and paths
    /// and cannot go back.
    #[test]
    fn a_chain_resumes_from_its_current_seed_and_its_leaves() {
        let mut keys = CommittedMaskKeys::from_seed(5, 100, 3, [7; 32]).unwrap();
        keys.retire(102).unwrap();
        let commitment = keys.commitment();
        let (position, seed, leaves) = keys.state();
        assert_eq!((position, leaves.len()), (3, 8));
        assert_ne!(seed, [7; 32]);
        let leaves = leaves.to_vec();
        let mut resumed = CommittedMaskKeys::resume(5, 100, 3, position, seed, &leaves).unwrap();
        assert_eq!(resumed.commitment(), commitment);
        assert_eq!(resumed.remaining(), 5);
        assert!(resumed.key(102).is_err());
        for generation in 103..108 {
            let (key, path) = resumed.key(generation).unwrap();
            let (expected, expected_path) = keys.key(generation).unwrap();
            let public = key.public_key_bytes().unwrap();
            assert_eq!(public, expected.public_key_bytes().unwrap());
            assert_eq!(path, expected_path);
            assert!(commitment.verify(5, generation, &public, &path));
            // A device that keeps the leaves alone computes the same path.
            assert_eq!(
                crate::merkle::path_from_leaves(3, &leaves, generation - 100).unwrap(),
                path
            );
        }
        // Leaves that are not the tree's, too few of them, a position
        // beyond the window.
        assert!(CommittedMaskKeys::resume(5, 100, 3, 3, seed, &leaves[..7]).is_err());
        assert!(CommittedMaskKeys::resume(5, 100, 3, 9, seed, &leaves).is_err());
        assert!(CommittedMaskKeys::resume(0, 100, 3, 3, seed, &leaves).is_err());
        // A seed that is not the one of the declared position: the first
        // seed declared at position 3, the current one at position 4, an
        // arbitrary one.
        for (position, wrong) in [(3, [7u8; 32]), (4, seed), (3, [9u8; 32])] {
            assert_eq!(
                CommittedMaskKeys::resume(5, 100, 3, position, wrong, &leaves).err(),
                Some(Error::Authentication)
            );
        }
        let exhausted = CommittedMaskKeys::resume(5, 100, 3, 8, seed, &leaves).unwrap();
        assert_eq!(exhausted.remaining(), 0);
        assert!(exhausted.is_retired(107));
    }

    /// Two clusters of one batch, each in its own subtree of height three:
    /// four sensors and their gateway, the sensors with committed keys.
    struct Clustered {
        identities: BTreeMap<NodeId, MlDsa44Identity>,
        keys: BTreeMap<NodeId, CommittedMaskKeys>,
        /// The first cluster: sensors 1 to 4, then the gateway.
        first: Vec<DeviceCertificate>,
        second: Vec<DeviceCertificate>,
        batch: MerkleAnchor,
        cluster: MerkleAnchor,
    }

    fn clustered() -> Clustered {
        let identities: BTreeMap<NodeId, MlDsa44Identity> = (1..=8)
            .map(|id| (id, MlDsa44Identity::generate()))
            .collect();
        let keys: BTreeMap<NodeId, CommittedMaskKeys> = (1..=4)
            .map(|id| (id, CommittedMaskKeys::generate(id, 1, 3).unwrap()))
            .collect();
        let sensor = |id: NodeId| {
            unissued_certificate(
                id,
                DeviceRole::Sensor,
                0,
                100,
                &identities[&id],
                keys.get(&id).map(CommittedMaskKeys::commitment),
            )
        };
        let gateway = |id: NodeId| {
            unissued_certificate(
                id,
                DeviceRole::Gateway,
                0,
                100,
                &MlDsa65Identity::generate(),
                None,
            )
        };
        let mut clusters = vec![
            (1..=4)
                .map(sensor)
                .chain([gateway(100)])
                .collect::<Vec<_>>(),
            (5..=8)
                .map(sensor)
                .chain([gateway(101)])
                .collect::<Vec<_>>(),
        ];
        let batch = issue_clustered_certificates(5, 3, &mut clusters).unwrap();
        let own = &clusters[0][0];
        let cluster = batch
            .cluster_anchor(&own.signing_bytes(), &own.pa_signature, 3)
            .unwrap();
        let second = clusters.pop().unwrap();
        let first = clusters.pop().unwrap();
        Clustered {
            identities,
            keys,
            first,
            second,
            batch,
            cluster,
        }
    }

    /// The leaves of the first cluster as a sensor is given them: its
    /// sensors' certificates without any evidence, and the gateway's leaf.
    fn whole(c: &Clustered) -> Vec<ClusterLeaf> {
        c.first
            .iter()
            .map(|certificate| {
                if certificate.role == DeviceRole::Sensor {
                    let mut bare = certificate.clone();
                    bare.pa_signature.clear();
                    ClusterLeaf::Certificate(bare)
                } else {
                    ClusterLeaf::Other(certificate_leaf(certificate))
                }
            })
            .collect()
    }

    /// A sensor given every leaf of its cluster recomputes the cluster's
    /// root and needs no proof for any certificate. Roots are then
    /// established on that directory.
    #[test]
    fn a_cluster_given_whole_needs_no_proofs() {
        let mut c = clustered();
        let directory =
            PeerDirectory::verified_cluster(whole(&c), 1, &BTreeSet::new(), &c.cluster).unwrap();
        assert_eq!(directory.members(), BTreeSet::from([1, 2, 3, 4]));
        let identities: BTreeMap<NodeId, MlDsa44Identity> = std::mem::take(&mut c.identities)
            .into_iter()
            .filter(|(id, _)| *id <= 4)
            .collect();
        let (roots, _) =
            establish_pairwise_roots_committed(1, 1, &directory, &identities, &mut c.keys).unwrap();
        assert_pairs_agree(&roots);
        // The anchor of the batch is not the cluster's, nor is the other
        // cluster's.
        let other = &c.second[0];
        let other_anchor = c
            .batch
            .cluster_anchor(&other.signing_bytes(), &other.pa_signature, 3)
            .unwrap();
        for anchor in [&c.batch, &other_anchor] {
            assert_eq!(
                PeerDirectory::verified_cluster(whole(&c), 1, &BTreeSet::new(), anchor).err(),
                Some(Error::Authentication)
            );
        }
    }

    #[test]
    fn a_cluster_given_whole_must_be_given_exactly() {
        let c = clustered();
        let check = |leaves: Vec<ClusterLeaf>, revoked: &BTreeSet<NodeId>| {
            PeerDirectory::verified_cluster(leaves, 1, revoked, &c.cluster)
                .map(|directory| directory.members())
        };
        let none = BTreeSet::new();
        let good = whole(&c);
        assert_eq!(check(good.clone(), &none).unwrap().len(), 4);
        // A leaf left out, two exchanged, one added, a changed certificate,
        // a sensor of the other cluster in a member's place.
        let mut missing = good.clone();
        missing.remove(1);
        let mut exchanged = good.clone();
        exchanged.swap(0, 1);
        let mut longer = good.clone();
        longer.push(ClusterLeaf::Other([0; 32]));
        let mut changed = good.clone();
        if let ClusterLeaf::Certificate(certificate) = &mut changed[2] {
            certificate.valid_until += 1;
        }
        let mut foreign = good.clone();
        foreign[3] = ClusterLeaf::Certificate(c.second[0].clone());
        let mut uncommitted = good.clone();
        if let ClusterLeaf::Certificate(certificate) = &mut uncommitted[0] {
            certificate.key_commitment = None;
        }
        for leaves in [missing, exchanged, longer, changed, foreign, uncommitted] {
            assert_eq!(check(leaves, &none).err(), Some(Error::Authentication));
        }
        assert!(check(Vec::new(), &none).is_err());
        // The gateway is a leaf of the cluster and not a member: given as a
        // certificate it is refused for its role.
        let mut with_gateway = good.clone();
        with_gateway[4] = ClusterLeaf::Certificate(c.first[4].clone());
        assert_eq!(
            check(with_gateway, &none).err(),
            Some(Error::Authentication)
        );
        // A revoked sensor is refused as a certificate and may be given as
        // a bare leaf, which leaves it out of the roster.
        let revoked = BTreeSet::from([2]);
        assert_eq!(
            check(good.clone(), &revoked).err(),
            Some(Error::Authentication)
        );
        let mut without = good.clone();
        without[1] = ClusterLeaf::Other(certificate_leaf(&c.first[1]));
        assert_eq!(check(without, &revoked).unwrap(), BTreeSet::from([1, 3, 4]));
        // A sensor outside its validity is refused as a certificate, at an
        // epoch before it and at one after it, and may be given bare.
        for epoch in [0u32, 101] {
            let mut timed = c.first.clone();
            let mut clusters = vec![timed.clone(), c.second.clone()];
            clusters[0][1].valid_from = 1;
            let batch = issue_clustered_certificates(5, 3, &mut clusters).unwrap();
            timed.clone_from(&clusters[0]);
            let anchor = batch
                .cluster_anchor(&timed[0].signing_bytes(), &timed[0].pa_signature, 3)
                .unwrap();
            let leaves = |bare: bool| -> Vec<ClusterLeaf> {
                timed
                    .iter()
                    .enumerate()
                    .map(|(index, certificate)| {
                        let outside = epoch == 101 || index == 1;
                        if certificate.role != DeviceRole::Sensor || (bare && outside) {
                            ClusterLeaf::Other(certificate_leaf(certificate))
                        } else {
                            ClusterLeaf::Certificate(certificate.clone())
                        }
                    })
                    .collect()
            };
            assert_eq!(
                PeerDirectory::verified_cluster(leaves(false), epoch, &none, &anchor).err(),
                Some(Error::Authentication),
                "epoch {epoch}"
            );
            if epoch == 0 {
                let roster = PeerDirectory::verified_cluster(leaves(true), epoch, &none, &anchor)
                    .unwrap()
                    .members();
                assert_eq!(roster, BTreeSet::from([1, 3, 4]));
            }
        }
        // A certified sensor whose identifier is not a member identifier.
        let mut wide = c.first.clone();
        wide[3].device_id = 70;
        let mut clusters = vec![wide, c.second.clone()];
        let batch = issue_clustered_certificates(5, 3, &mut clusters).unwrap();
        let anchor = batch
            .cluster_anchor(
                &clusters[0][0].signing_bytes(),
                &clusters[0][0].pa_signature,
                3,
            )
            .unwrap();
        let leaves: Vec<ClusterLeaf> = clusters[0]
            .iter()
            .map(|certificate| match certificate.role {
                DeviceRole::Sensor => ClusterLeaf::Certificate(certificate.clone()),
                _ => ClusterLeaf::Other(certificate_leaf(certificate)),
            })
            .collect();
        assert!(matches!(
            PeerDirectory::verified_cluster(leaves, 1, &none, &anchor),
            Err(Error::InvalidConfig(_))
        ));
        // More leaves than the subtree has.
        let mut flood = good.clone();
        flood.resize(9, ClusterLeaf::Other([0; 32]));
        assert_eq!(check(flood, &none).err(), Some(Error::Authentication));
        // A subtree height one too large spans two clusters that number
        // their sensors alike: the two certificates of one identifier are
        // refused together.
        let pair = |tag: u8| -> Vec<DeviceCertificate> {
            (1..=2)
                .map(|id| {
                    let mut certificate = unissued_certificate(
                        id,
                        DeviceRole::Sensor,
                        0,
                        100,
                        &MlDsa44Identity::generate(),
                        None,
                    );
                    certificate.valid_until = 100 + u32::from(tag);
                    certificate
                })
                .collect()
        };
        let mut clusters = vec![pair(0), pair(1)];
        let batch = issue_clustered_certificates(3, 1, &mut clusters).unwrap();
        let own = &clusters[0][0];
        let too_high = batch
            .cluster_anchor(&own.signing_bytes(), &own.pa_signature, 2)
            .unwrap();
        let spanning: Vec<ClusterLeaf> = clusters
            .iter()
            .flatten()
            .cloned()
            .map(ClusterLeaf::Certificate)
            .collect();
        assert_eq!(
            PeerDirectory::verified_cluster(spanning, 1, &none, &too_high).err(),
            Some(Error::DuplicateId)
        );
        // A roster needs two sensors.
        let lone: Vec<ClusterLeaf> = good
            .iter()
            .enumerate()
            .map(|(index, leaf)| match leaf {
                ClusterLeaf::Certificate(certificate) if index > 0 => {
                    ClusterLeaf::Other(certificate_leaf(certificate))
                }
                other => other.clone(),
            })
            .collect();
        assert!(matches!(check(lone, &none), Err(Error::InvalidConfig(_))));
    }

    /// The transcript holds a digest of what was certified and not of the
    /// evidence, so a sensor that holds its peers' certificates with whole
    /// proofs, one that holds them with cluster proofs, one that was given
    /// the cluster whole and one that holds them under an authority's
    /// signature establish the same roots.
    #[test]
    fn sensors_that_hold_certificates_in_different_forms_agree() {
        let mut c = clustered();
        let sensors = || {
            c.first
                .iter()
                .filter(|x| x.role == DeviceRole::Sensor)
                .cloned()
        };
        let none = BTreeSet::new();
        let whole_proofs = PeerDirectory::verified(sensors(), 1, &none, &c.batch).unwrap();
        let cluster_proofs = PeerDirectory::verified(
            sensors().map(|mut certificate| {
                certificate.pa_signature = cluster_proof(&certificate.pa_signature, 3).unwrap();
                certificate
            }),
            1,
            &none,
            &c.cluster,
        )
        .unwrap();
        let no_proofs = PeerDirectory::verified_cluster(whole(&c), 1, &none, &c.cluster).unwrap();
        // And one that holds the same certificates under the signature of
        // an authority.
        let authority = MlDsa65Identity::generate();
        let signed = PeerDirectory::verified(
            sensors().map(|mut certificate| {
                certificate.issue(&authority);
                certificate
            }),
            1,
            &none,
            &authority.verifier(),
        )
        .unwrap();
        let directories = [&whole_proofs, &cluster_proofs, &no_proofs, &signed];
        let mut setups = Vec::new();
        let mut adverts = Vec::new();
        for (index, directory) in directories.iter().enumerate() {
            let id = index as NodeId + 1;
            let (setup, advert) =
                MaskKeySetup::begin_committed(id, 1, 1, directory, c.keys.get_mut(&id).unwrap())
                    .unwrap();
            setups.push(setup);
            adverts.push(advert);
        }
        let mut deliveries = Vec::new();
        for (index, directory) in directories.iter().enumerate() {
            setups[index].accept_adverts(&adverts, directory).unwrap();
            let bundle = setups[index]
                .encapsulate(directory, &c.identities[&(index as NodeId + 1)])
                .unwrap();
            deliveries.extend(bundle.deliveries());
        }
        for delivery in deliveries {
            let recipient = usize::from(delivery.recipient) - 1;
            let confirm = setups[recipient]
                .accept_delivery(&delivery, directories[recipient])
                .unwrap();
            setups[usize::from(confirm.recipient) - 1]
                .accept_confirm(&confirm)
                .unwrap();
        }
        let roots: BTreeMap<NodeId, PairwiseRoots> = setups
            .into_iter()
            .enumerate()
            .map(|(index, setup)| {
                let id = index as NodeId + 1;
                (
                    id,
                    setup
                        .finish_committed(c.keys.get_mut(&id).unwrap())
                        .unwrap(),
                )
            })
            .collect();
        assert_pairs_agree(&roots);
    }
}
