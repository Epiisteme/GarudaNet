//! Pairwise mask roots from a classical key agreement.
//!
//! This is the counterpart of `garudanet::mask_keys` with X25519 in place of
//! ML-KEM-512 and Ed25519 in place of ML-DSA-44. For one mask-key generation
//! each sensor publishes a fresh X25519 key signed with its identity. Diffie-
//! Hellman is non-interactive, so once the advertisements are out both ends
//! of a pair can compute their shared secret: there is no ciphertext, no
//! bundle and no delivery. The root is derived with GarudaNet's own
//! `derive_pairwise_seed` over a transcript that binds the cluster, the
//! generation, both identity keys and the digest of the whole set of
//! advertised keys, and the higher-numbered sensor of each pair answers with
//! a key-confirmation tag, as in GarudaNet.
//!
//! The roots are returned as `garudanet::aggregation::PairwiseRoots`, so
//! GarudaNet's aggregation rounds run on them unchanged. That is the point of
//! the module: with long-lived pairwise roots the cost of an epoch does not
//! depend on how the roots were agreed, and the post-quantum premium is the
//! difference between this module and `garudanet::mask_keys`.

use std::collections::{BTreeMap, BTreeSet};

use garudanet::{
    Digest, NodeId, Seed,
    aggregation::{MAX_MEMBER_ID, PairwiseRoots},
    crypto::{ct_eq, hash, mac},
    error::{Error, Result},
    join::derive_pairwise_seed,
    protocol::AttestationSigner,
};
use zeroize::Zeroize;

use crate::suite::{
    DhKey, ED25519_SIGNATURE_BYTES, Ed25519Identity, Ed25519Verifier, X25519_PUBLIC_KEY_BYTES,
    verify_batch,
};

fn scope(cluster: u8, generation: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    out[0] = cluster;
    out[1..].copy_from_slice(&generation.to_le_bytes());
    out
}

/// Verified Ed25519 identity keys of the sensors of one cluster. GarudaNet's
/// `PeerDirectory` plays the same part: certificates reach a sensor already
/// checked against the provisioning authority.
pub struct ClassicalDirectory {
    keys: BTreeMap<NodeId, Ed25519Verifier>,
}

impl ClassicalDirectory {
    pub fn new(keys: BTreeMap<NodeId, Ed25519Verifier>) -> Result<Self> {
        if keys.len() < 2 {
            return Err(Error::InvalidConfig("mask keys need at least two sensors"));
        }
        if keys.keys().any(|id| !(1..=MAX_MEMBER_ID).contains(id)) {
            return Err(Error::InvalidConfig("member ids must be 1..=64"));
        }
        Ok(Self { keys })
    }

    pub fn members(&self) -> BTreeSet<NodeId> {
        self.keys.keys().copied().collect()
    }

    pub fn verifier(&self, node: NodeId) -> Result<&Ed25519Verifier> {
        self.keys.get(&node).ok_or(Error::RosterMismatch)
    }
}

/// A sensor's signed X25519 key for one mask-key generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootKeyAdvert {
    pub node: NodeId,
    pub cluster: u8,
    pub generation: u32,
    pub public_key: [u8; X25519_PUBLIC_KEY_BYTES],
    pub signature: Vec<u8>,
}

impl RootKeyAdvert {
    /// Same layout as `garudanet::mask_keys::MaskKeyAdvert`: node, scope and
    /// two length-prefixed fields.
    pub const ENCODED_BYTES: usize =
        2 + 5 + 2 + X25519_PUBLIC_KEY_BYTES + 2 + ED25519_SIGNATURE_BYTES;

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-baseline/root-key-advert".to_vec();
        out.extend_from_slice(&scope(self.cluster, self.generation));
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&self.public_key);
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.signature.len() != ED25519_SIGNATURE_BYTES {
            return Err(Error::InvalidFrame);
        }
        let mut out = Vec::with_capacity(Self::ENCODED_BYTES);
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&scope(self.cluster, self.generation));
        out.extend_from_slice(&(X25519_PUBLIC_KEY_BYTES as u16).to_le_bytes());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&(ED25519_SIGNATURE_BYTES as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() != Self::ENCODED_BYTES
            || input[7..9] != (X25519_PUBLIC_KEY_BYTES as u16).to_le_bytes()
            || input[41..43] != (ED25519_SIGNATURE_BYTES as u16).to_le_bytes()
        {
            return Err(Error::InvalidFrame);
        }
        Ok(Self {
            node: u16::from_le_bytes([input[0], input[1]]),
            cluster: input[2],
            generation: u32::from_le_bytes(input[3..7].try_into().unwrap()),
            public_key: input[9..41].try_into().unwrap(),
            signature: input[43..].to_vec(),
        })
    }
}

/// Key confirmation from the higher-numbered sensor of a pair to the lower.
/// Same layout and size as `garudanet::mask_keys::MaskKeyConfirm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootConfirm {
    pub sender: NodeId,
    pub recipient: NodeId,
    pub cluster: u8,
    pub generation: u32,
    pub tag: Digest,
}

impl RootConfirm {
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
        if input.len() != Self::ENCODED_BYTES {
            return Err(Error::InvalidFrame);
        }
        Ok(Self {
            sender: u16::from_le_bytes([input[0], input[1]]),
            recipient: u16::from_le_bytes([input[2], input[3]]),
            cluster: input[4],
            generation: u32::from_le_bytes(input[5..9].try_into().unwrap()),
            tag: input[9..].try_into().unwrap(),
        })
    }
}

fn confirm_tag(root: &Seed, transcript: &Digest) -> Digest {
    mac(root, b"baseline/root-confirm", transcript)
}

/// One sensor's side of an establishment.
pub struct RootSetup {
    id: NodeId,
    cluster: u8,
    generation: u32,
    members: BTreeSet<NodeId>,
    key: Option<DhKey>,
    roots: BTreeMap<NodeId, Seed>,
    transcripts: BTreeMap<NodeId, Digest>,
    awaiting_confirm: BTreeSet<NodeId>,
}

impl RootSetup {
    /// Generates this sensor's key for the generation and signs it.
    pub fn begin(
        id: NodeId,
        cluster: u8,
        generation: u32,
        directory: &ClassicalDirectory,
        identity: &Ed25519Identity,
    ) -> Result<(Self, RootKeyAdvert)> {
        let members = directory.members();
        if directory.verifier(id)?.public_key_bytes().as_slice() != identity.public_key_bytes() {
            return Err(Error::Authentication);
        }
        let key = DhKey::generate()?;
        let mut advert = RootKeyAdvert {
            node: id,
            cluster,
            generation,
            public_key: key.public_key(),
            signature: Vec::new(),
        };
        advert.signature = identity.sign(&advert.signing_bytes());
        Ok((
            Self {
                id,
                cluster,
                generation,
                members,
                key: Some(key),
                roots: BTreeMap::new(),
                transcripts: BTreeMap::new(),
                awaiting_confirm: BTreeSet::new(),
            },
            advert,
        ))
    }

    /// Verifies one advertisement from every other member, derives the root
    /// of every pair and destroys the generation key. Returns the
    /// confirmations this sensor owes to its lower-numbered peers.
    pub fn accept_adverts(
        &mut self,
        adverts: &[RootKeyAdvert],
        directory: &ClassicalDirectory,
    ) -> Result<Vec<RootConfirm>> {
        let key = self.key.take().ok_or(Error::InvalidState)?;
        let mut peer_keys = BTreeMap::new();
        let mut messages = Vec::with_capacity(adverts.len());
        let mut signatures = Vec::with_capacity(adverts.len());
        let mut verifiers = Vec::with_capacity(adverts.len());
        for advert in adverts {
            if advert.cluster != self.cluster
                || advert.generation != self.generation
                || !self.members.contains(&advert.node)
            {
                return Err(Error::RosterMismatch);
            }
            if advert.node == self.id {
                // A relay may reflect our own advertisement, unmodified.
                if advert.public_key != key.public_key() {
                    return Err(Error::Authentication);
                }
                continue;
            }
            messages.push(advert.signing_bytes());
            signatures.push(advert.signature.as_slice());
            verifiers.push(directory.verifier(advert.node)?);
            if peer_keys.insert(advert.node, advert.public_key).is_some() {
                return Err(Error::DuplicateId);
            }
        }
        // All signatures are verified, in one batch, before any key is used.
        if !verify_batch(
            &messages.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            &signatures,
            &verifiers,
        ) {
            return Err(Error::Authentication);
        }
        if peer_keys.len() + 1 != self.members.len() {
            return Err(Error::RosterMismatch);
        }
        let scope = scope(self.cluster, self.generation);
        let own_public = key.public_key();
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let public = if *member == self.id {
                &own_public
            } else {
                &peer_keys[member]
            };
            let mut part = member.to_le_bytes().to_vec();
            part.extend_from_slice(public);
            parts.push(part);
        }
        let mut input: Vec<&[u8]> = vec![b"EPICWSN-baseline/root-key-adverts", &scope];
        input.extend(parts.iter().map(Vec::as_slice));
        let advert_digest = hash(&input);

        let mut confirmations = Vec::new();
        for (peer, public) in &peer_keys {
            let (low, high) = (self.id.min(*peer), self.id.max(*peer));
            let transcript = hash(&[
                b"EPICWSN-baseline/root-transcript",
                &scope,
                &low.to_le_bytes(),
                &high.to_le_bytes(),
                &directory.verifier(low)?.public_key_bytes(),
                &directory.verifier(high)?.public_key_bytes(),
                &advert_digest,
            ]);
            let mut shared = key.agree(public)?;
            let root = derive_pairwise_seed(&shared, &transcript, low, high);
            shared.zeroize();
            if self.id == high {
                confirmations.push(RootConfirm {
                    sender: self.id,
                    recipient: *peer,
                    cluster: self.cluster,
                    generation: self.generation,
                    tag: confirm_tag(&root, &transcript),
                });
            } else {
                self.awaiting_confirm.insert(*peer);
            }
            self.roots.insert(*peer, root);
            self.transcripts.insert(*peer, transcript);
        }
        // `key` is dropped here and its secret zeroized.
        Ok(confirmations)
    }

    /// Verifies key confirmation from a higher-numbered peer.
    pub fn accept_confirm(&mut self, confirm: &RootConfirm) -> Result<()> {
        if confirm.cluster != self.cluster
            || confirm.generation != self.generation
            || confirm.recipient != self.id
        {
            return Err(Error::RosterMismatch);
        }
        if !self.awaiting_confirm.contains(&confirm.sender) {
            return Err(Error::InvalidState);
        }
        let root = self.roots.get(&confirm.sender).ok_or(Error::InvalidState)?;
        let transcript = self
            .transcripts
            .get(&confirm.sender)
            .ok_or(Error::InvalidState)?;
        if !ct_eq(&confirm_tag(root, transcript), &confirm.tag) {
            return Err(Error::Authentication);
        }
        self.awaiting_confirm.remove(&confirm.sender);
        Ok(())
    }

    /// Completes establishment: a root with every peer, and confirmation of
    /// every root this sensor is the lower end of.
    pub fn finish(mut self) -> Result<PairwiseRoots> {
        if self.key.is_some()
            || self.roots.len() + 1 != self.members.len()
            || !self.awaiting_confirm.is_empty()
        {
            return Err(Error::InvalidState);
        }
        PairwiseRoots::new(
            self.cluster,
            self.generation,
            self.id,
            std::mem::take(&mut self.roots),
        )
    }
}

impl Drop for RootSetup {
    fn drop(&mut self) {
        for root in self.roots.values_mut() {
            root.zeroize();
        }
    }
}

/// Bytes exchanged during one establishment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClassicalSetupBytes {
    pub adverts: usize,
    pub confirmations: usize,
}

impl ClassicalSetupBytes {
    /// Bytes the sensors transmit.
    pub fn uplink(&self) -> usize {
        self.adverts + self.confirmations
    }

    /// Bytes the relay forwards to a roster of `members` sensors: every
    /// advertisement to every other sensor and one confirmation per pair.
    pub fn downlink(&self, members: usize) -> usize {
        self.adverts * members.saturating_sub(1) + self.confirmations
    }
}

/// Runs a complete establishment for every sensor in `directory`, with all
/// messages passing through their wire encodings as a relay would carry
/// them. The counterpart of `garudanet::mask_keys::establish_pairwise_roots`.
pub fn establish_classical_roots(
    cluster: u8,
    generation: u32,
    directory: &ClassicalDirectory,
    identities: &BTreeMap<NodeId, Ed25519Identity>,
) -> Result<(BTreeMap<NodeId, PairwiseRoots>, ClassicalSetupBytes)> {
    let members = directory.members();
    if identities.keys().copied().collect::<BTreeSet<_>>() != members {
        return Err(Error::RosterMismatch);
    }
    let mut bytes = ClassicalSetupBytes::default();
    let mut setups = BTreeMap::new();
    let mut adverts = Vec::new();
    for (id, identity) in identities {
        let (setup, advert) = RootSetup::begin(*id, cluster, generation, directory, identity)?;
        let wire = advert.encode()?;
        bytes.adverts += wire.len();
        adverts.push(RootKeyAdvert::decode(&wire)?);
        setups.insert(*id, setup);
    }
    let mut confirmations = Vec::new();
    for setup in setups.values_mut() {
        for confirm in setup.accept_adverts(&adverts, directory)? {
            let wire = confirm.encode();
            bytes.confirmations += wire.len();
            confirmations.push(RootConfirm::decode(&wire)?);
        }
    }
    for confirm in &confirmations {
        setups
            .get_mut(&confirm.recipient)
            .ok_or(Error::RosterMismatch)?
            .accept_confirm(confirm)?;
    }
    let mut roots = BTreeMap::new();
    for (id, setup) in setups {
        roots.insert(id, setup.finish()?);
    }
    Ok((roots, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster(n: NodeId) -> (ClassicalDirectory, BTreeMap<NodeId, Ed25519Identity>) {
        let identities: BTreeMap<NodeId, Ed25519Identity> = (1..=n)
            .map(|id| (id, Ed25519Identity::generate().unwrap()))
            .collect();
        let directory = ClassicalDirectory::new(
            identities
                .iter()
                .map(|(id, identity)| (*id, identity.verifier()))
                .collect(),
        )
        .unwrap();
        (directory, identities)
    }

    #[test]
    fn every_sensor_ends_with_a_root_for_every_peer() {
        let (directory, identities) = cluster(5);
        let (roots, bytes) = establish_classical_roots(1, 1, &directory, &identities).unwrap();
        for (id, own) in &roots {
            let expected: BTreeSet<NodeId> = (1..=5).filter(|peer| peer != id).collect();
            assert_eq!(own.peers(), expected);
            assert_eq!((own.cluster(), own.generation(), own.node()), (1, 1, *id));
        }
        assert_eq!(bytes.adverts, 5 * RootKeyAdvert::ENCODED_BYTES);
        assert_eq!(bytes.confirmations, 10 * RootConfirm::ENCODED_BYTES);
    }

    #[test]
    fn wire_encodings_round_trip() {
        let (directory, identities) = cluster(2);
        let (_, advert) = RootSetup::begin(1, 3, 9, &directory, &identities[&1]).unwrap();
        let wire = advert.encode().unwrap();
        assert_eq!(wire.len(), RootKeyAdvert::ENCODED_BYTES);
        assert_eq!(RootKeyAdvert::decode(&wire).unwrap(), advert);
        assert!(RootKeyAdvert::decode(&wire[..wire.len() - 1]).is_err());
        let confirm = RootConfirm {
            sender: 2,
            recipient: 1,
            cluster: 3,
            generation: 9,
            tag: [5; 32],
        };
        assert_eq!(RootConfirm::decode(&confirm.encode()).unwrap(), confirm);
    }

    #[test]
    fn a_substituted_key_is_refused() {
        let (directory, identities) = cluster(3);
        let (mut one, a1) = RootSetup::begin(1, 1, 1, &directory, &identities[&1]).unwrap();
        let (_, a2) = RootSetup::begin(2, 1, 1, &directory, &identities[&2]).unwrap();
        let (_, mut a3) = RootSetup::begin(3, 1, 1, &directory, &identities[&3]).unwrap();
        a3.public_key = DhKey::generate().unwrap().public_key();
        assert_eq!(
            one.accept_adverts(&[a1, a2, a3], &directory).err(),
            Some(Error::Authentication)
        );
    }

    #[test]
    fn a_withheld_advertisement_is_refused() {
        let (directory, identities) = cluster(3);
        let (mut one, a1) = RootSetup::begin(1, 1, 1, &directory, &identities[&1]).unwrap();
        let (_, a2) = RootSetup::begin(2, 1, 1, &directory, &identities[&2]).unwrap();
        assert_eq!(
            one.accept_adverts(&[a1, a2], &directory).err(),
            Some(Error::RosterMismatch)
        );
    }

    /// A relay that shows two sensors different key sets leaves them with
    /// different roots, and the confirmation fails.
    #[test]
    fn different_advertisement_sets_do_not_confirm() {
        let (directory, identities) = cluster(3);
        let (mut one, a1) = RootSetup::begin(1, 1, 1, &directory, &identities[&1]).unwrap();
        let (mut two, a2) = RootSetup::begin(2, 1, 1, &directory, &identities[&2]).unwrap();
        let (_, a3) = RootSetup::begin(3, 1, 1, &directory, &identities[&3]).unwrap();
        let (_, a3_again) = RootSetup::begin(3, 1, 1, &directory, &identities[&3]).unwrap();
        one.accept_adverts(&[a1.clone(), a2.clone(), a3], &directory)
            .unwrap();
        let confirmations = two.accept_adverts(&[a1, a2, a3_again], &directory).unwrap();
        let to_one = confirmations.iter().find(|c| c.recipient == 1).unwrap();
        assert_eq!(one.accept_confirm(to_one), Err(Error::Authentication));
        assert!(one.finish().is_err());
    }
}
