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

use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Seed,
    aggregation::{MAX_MEMBER_ID, PairwiseRoots},
    crypto::{ct_eq, hash, kdf, mac},
    error::{Error, Result},
    join::{Cursor, DeviceCertificate, DeviceRole, derive_pairwise_seed, push_len16},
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

    fn certificate_digest(&self, node: NodeId) -> Result<Digest> {
        Ok(hash(&[
            b"EPICWSN-v1/certificate-digest",
            &self.certificate(node)?.encode()?,
        ]))
    }
}

/// A sensor's signed ML-KEM public key for one mask-key generation.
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
}

impl MaskKeySetup {
    /// Generates this sensor's generation key and its signed advertisement.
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
        let key = MlKem512GenerationKey::generate();
        let own_public_key = key.public_key_bytes()?;
        let mut advert = MaskKeyAdvert {
            node: id,
            cluster,
            generation,
            kem_public_key: own_public_key.clone(),
            signature: Vec::new(),
        };
        advert.signature = identity.sign(&advert.signing_bytes());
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
            },
            advert,
        ))
    }

    /// Verifies one advertisement from every other roster member. The set
    /// must be complete: a relay cannot shrink the roster by withholding one.
    pub fn accept_adverts(
        &mut self,
        adverts: &[MaskKeyAdvert],
        directory: &PeerDirectory,
    ) -> Result<()> {
        if self.advert_digest.is_some() {
            return Err(Error::InvalidState);
        }
        let mut peer_keys = BTreeMap::new();
        for advert in adverts {
            if advert.cluster != self.cluster
                || advert.generation != self.generation
                || !self.members.contains(&advert.node)
            {
                return Err(Error::RosterMismatch);
            }
            if advert.node == self.id {
                // A relay may reflect our own advertisement, unmodified.
                if advert.kem_public_key != self.own_public_key {
                    return Err(Error::Authentication);
                }
                continue;
            }
            if advert.kem_public_key.len() != ML_KEM_512_PUBLIC_KEY_BYTES
                || !directory
                    .verifier(advert.node)?
                    .verify(&advert.signing_bytes(), &advert.signature)
            {
                return Err(Error::Authentication);
            }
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
            let key = if *member == self.id {
                &self.own_public_key
            } else {
                &peer_keys[member]
            };
            let mut part = member.to_le_bytes().to_vec();
            part.extend_from_slice(&hash(&[b"EPICWSN-v1/mask-key-public", key]));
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

    /// Completes establishment. Requires a root with every peer and key
    /// confirmation for every root this sensor encapsulated. The generation
    /// key is destroyed before the roots are returned.
    pub fn finish(mut self) -> Result<PairwiseRoots> {
        if self.roots.len() + 1 != self.members.len() || !self.awaiting_confirm.is_empty() {
            return Err(Error::InvalidState);
        }
        self.key.erase()?;
        PairwiseRoots::new(
            self.cluster,
            self.generation,
            self.id,
            std::mem::take(&mut self.roots),
        )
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
    let members = directory.members();
    if identities.keys().copied().collect::<BTreeSet<_>>() != members {
        return Err(Error::RosterMismatch);
    }
    let mut bytes = MaskKeySetupBytes::default();
    let mut setups = BTreeMap::new();
    let mut adverts = Vec::new();
    for (id, identity) in identities {
        let (setup, advert) = MaskKeySetup::begin(*id, cluster, generation, directory, identity)?;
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
        roots.insert(id, setup.finish()?);
    }
    Ok((roots, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aggregation::{OsEntropy, SecAggNode, SecretKind, SurvivorRoster, unmask},
        pqc::{MlDsa44Identity, MlDsa65Identity},
        pqc_join::issue_ml_dsa_certificate,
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
}
