//! The secure aggregation protocol of Bonawitz et al. (CCS 2017).
//!
//! This is Figure 4 of "Practical Secure Aggregation for Privacy-Preserving
//! Machine Learning" in the variant secure against an active adversary, with
//! X25519 as the key agreement, Ed25519 as the signature scheme and
//! GarudaNet's own symmetric layer: Ascon-AEAD128 for the encrypted shares,
//! Ascon-XOF128 for key derivation and mask expansion, and Shamir sharing
//! over GF(2^8) with the same threshold. Sums are in `Z_2^32` per dimension,
//! as in GarudaNet.
//!
//! One aggregation has five rounds. The paper numbers them 0 to 4.
//!
//! 0. *Advertise keys.* A user draws two fresh key pairs, `c` for the
//!    channel that carries its shares and `s` for the pairwise masks, and
//!    signs the two public keys.
//! 1. *Share keys.* Having verified every other user's signature, the user
//!    draws a self-mask seed `b`, splits the private key `s` and the seed
//!    `b` into shares, and encrypts one pair of shares to each other user.
//! 2. *Masked input.* The user agrees a mask seed with every user that
//!    shared, and submits its input under the pairwise masks and the
//!    self-mask.
//! 3. *Consistency check.* The user signs the set of survivors.
//! 4. *Unmasking.* Having verified a threshold of those signatures, the user
//!    decrypts the shares it was sent and releases, for each user, a share
//!    of `b` if that user survived and a share of its private key `s` if it
//!    dropped out. The server reconstructs each dropout's private key and
//!    recomputes that dropout's pairwise mask with every survivor.
//!
//! Everything is fresh in every aggregation, because revealing a private
//! key ends its use. The design choices of this module that the paper leaves
//! open are made in the baseline's favour where they affect cost: a user is
//! not sent its own entry of a list, objects carry the shortest header that
//! identifies them, a user verifies the signatures of a list in one batch,
//! and the server verifies no signature.
//!
//! What this protocol does not do, and GarudaNet does: it does not commit to
//! shares, so a wrong share yields a wrong sum and not an error, and it
//! names no faulty dealer.

use std::collections::{BTreeMap, BTreeSet};

use garudanet::{
    Epoch, NodeId, Reading, Seed,
    aggregation::{MAX_MEMBER_ID, member_bitmap},
    crypto::{AeadKey, expand_mask, kdf, nonce, open, os_random, seal},
    error::{Error, Result},
    protocol::AttestationSigner,
    shamir::{Share, reconstruct, split_at},
};
use zeroize::Zeroize;

use crate::{
    roots::ClassicalDirectory,
    suite::{
        DhKey, ED25519_SIGNATURE_BYTES, Ed25519Identity, RecoveredDhKey, X25519_PUBLIC_KEY_BYTES,
        verify_batch,
    },
};

/// Two 32-byte shares under Ascon-AEAD128: 64 bytes and a 16-byte tag.
pub const ENCRYPTED_SHARES_BYTES: usize = 80;
const USER_HEADER_BYTES: usize = 7;
const SERVER_HEADER_BYTES: usize = 5;
const KEY_ENTRY_BYTES: usize = 2 * X25519_PUBLIC_KEY_BYTES + ED25519_SIGNATURE_BYTES;

fn user_header(cluster: u8, epoch: Epoch, sender: NodeId) -> [u8; USER_HEADER_BYTES] {
    let mut out = [0u8; USER_HEADER_BYTES];
    out[0] = cluster;
    out[1..5].copy_from_slice(&epoch.to_le_bytes());
    out[5..].copy_from_slice(&sender.to_le_bytes());
    out
}

fn server_header(cluster: u8, epoch: Epoch) -> [u8; SERVER_HEADER_BYTES] {
    let mut out = [0u8; SERVER_HEADER_BYTES];
    out[0] = cluster;
    out[1..].copy_from_slice(&epoch.to_le_bytes());
    out
}

struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.input.len() < len {
            return Err(Error::InvalidFrame);
        }
        let (head, rest) = self.input.split_at(len);
        self.input = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }

    fn finish(self) -> Result<()> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidFrame)
        }
    }
}

fn member_id(node: NodeId) -> Result<u8> {
    if (1..=MAX_MEMBER_ID).contains(&node) {
        Ok(node as u8)
    } else {
        Err(Error::InvalidConfig("member ids must be 1..=64"))
    }
}

fn members_from_bitmap(bitmap: u64) -> BTreeSet<NodeId> {
    (1..=MAX_MEMBER_ID)
        .filter(|node| bitmap & (1u64 << (node - 1)) != 0)
        .collect()
}

fn count_byte(count: usize) -> Result<u8> {
    u8::try_from(count).map_err(|_| Error::InvalidFrame)
}

/// Round 0, user to server: the two public keys of this aggregation, signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAdvert {
    pub cluster: u8,
    pub epoch: Epoch,
    pub sender: NodeId,
    pub channel_key: [u8; X25519_PUBLIC_KEY_BYTES],
    pub mask_key: [u8; X25519_PUBLIC_KEY_BYTES],
    pub signature: [u8; ED25519_SIGNATURE_BYTES],
}

impl KeyAdvert {
    pub const ENCODED_BYTES: usize = USER_HEADER_BYTES + KEY_ENTRY_BYTES;

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-baseline/secagg-keys".to_vec();
        out.extend_from_slice(&user_header(self.cluster, self.epoch, self.sender));
        out.extend_from_slice(&self.channel_key);
        out.extend_from_slice(&self.mask_key);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_BYTES);
        out.extend_from_slice(&user_header(self.cluster, self.epoch, self.sender));
        out.extend_from_slice(&self.channel_key);
        out.extend_from_slice(&self.mask_key);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let advert = Self {
            cluster: reader.u8()?,
            epoch: reader.u32()?,
            sender: reader.u16()?,
            channel_key: reader.array()?,
            mask_key: reader.array()?,
            signature: reader.array()?,
        };
        reader.finish()?;
        Ok(advert)
    }
}

/// Round 0, server to one user: the signed keys of every other user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyList {
    pub cluster: u8,
    pub epoch: Epoch,
    pub entries: Vec<KeyAdvert>,
}

impl KeyList {
    pub fn encoded_len(entries: usize) -> usize {
        SERVER_HEADER_BYTES + 1 + entries * (2 + KEY_ENTRY_BYTES)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.entries.len()));
        out.extend_from_slice(&server_header(self.cluster, self.epoch));
        out.push(count_byte(self.entries.len())?);
        for entry in &self.entries {
            out.extend_from_slice(&entry.sender.to_le_bytes());
            out.extend_from_slice(&entry.channel_key);
            out.extend_from_slice(&entry.mask_key);
            out.extend_from_slice(&entry.signature);
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let cluster = reader.u8()?;
        let epoch = reader.u32()?;
        let count = reader.u8()?;
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            entries.push(KeyAdvert {
                cluster,
                epoch,
                sender: reader.u16()?,
                channel_key: reader.array()?,
                mask_key: reader.array()?,
                signature: reader.array()?,
            });
        }
        reader.finish()?;
        Ok(Self {
            cluster,
            epoch,
            entries,
        })
    }
}

/// Round 1, user to server: one encrypted pair of shares for each other user.
/// The same type carries the server's delivery to one user, in which `party`
/// names the dealer of each entry instead of its recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedShares {
    pub party: NodeId,
    pub ciphertext: [u8; ENCRYPTED_SHARES_BYTES],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareBundle {
    pub cluster: u8,
    pub epoch: Epoch,
    pub sender: NodeId,
    pub entries: Vec<EncryptedShares>,
}

impl ShareBundle {
    pub fn encoded_len(entries: usize) -> usize {
        USER_HEADER_BYTES + 1 + entries * (2 + ENCRYPTED_SHARES_BYTES)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.entries.len()));
        out.extend_from_slice(&user_header(self.cluster, self.epoch, self.sender));
        out.push(count_byte(self.entries.len())?);
        for entry in &self.entries {
            out.extend_from_slice(&entry.party.to_le_bytes());
            out.extend_from_slice(&entry.ciphertext);
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let cluster = reader.u8()?;
        let epoch = reader.u32()?;
        let sender = reader.u16()?;
        let count = reader.u8()?;
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            entries.push(EncryptedShares {
                party: reader.u16()?,
                ciphertext: reader.array()?,
            });
        }
        reader.finish()?;
        Ok(Self {
            cluster,
            epoch,
            sender,
            entries,
        })
    }
}

/// Round 1, server to one user: the encrypted shares addressed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareDeliveries {
    pub cluster: u8,
    pub epoch: Epoch,
    pub entries: Vec<EncryptedShares>,
}

impl ShareDeliveries {
    pub fn encoded_len(entries: usize) -> usize {
        SERVER_HEADER_BYTES + 1 + entries * (2 + ENCRYPTED_SHARES_BYTES)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.entries.len()));
        out.extend_from_slice(&server_header(self.cluster, self.epoch));
        out.push(count_byte(self.entries.len())?);
        for entry in &self.entries {
            out.extend_from_slice(&entry.party.to_le_bytes());
            out.extend_from_slice(&entry.ciphertext);
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let cluster = reader.u8()?;
        let epoch = reader.u32()?;
        let count = reader.u8()?;
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            entries.push(EncryptedShares {
                party: reader.u16()?,
                ciphertext: reader.array()?,
            });
        }
        reader.finish()?;
        Ok(Self {
            cluster,
            epoch,
            entries,
        })
    }
}

/// Round 2, user to server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedInput {
    pub cluster: u8,
    pub epoch: Epoch,
    pub sender: NodeId,
    pub masked: Reading,
}

impl MaskedInput {
    pub fn encoded_len(dimensions: usize) -> usize {
        USER_HEADER_BYTES + dimensions * 4
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.masked.len()));
        out.extend_from_slice(&user_header(self.cluster, self.epoch, self.sender));
        for value in &self.masked {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let cluster = reader.u8()?;
        let epoch = reader.u32()?;
        let sender = reader.u16()?;
        if reader.input.len() % 4 != 0 {
            return Err(Error::InvalidFrame);
        }
        let masked = reader
            .input
            .chunks_exact(4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            .collect();
        Ok(Self {
            cluster,
            epoch,
            sender,
            masked,
        })
    }
}

/// Round 2, server to every survivor: the users whose input arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivorSet {
    pub cluster: u8,
    pub epoch: Epoch,
    pub survivors: BTreeSet<NodeId>,
}

impl SurvivorSet {
    pub const ENCODED_BYTES: usize = SERVER_HEADER_BYTES + 8;

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut out = b"EPICWSN-baseline/secagg-survivors".to_vec();
        out.extend_from_slice(&self.encode()?);
        Ok(out)
    }

    pub fn encode(&self) -> Result<[u8; Self::ENCODED_BYTES]> {
        let mut out = [0u8; Self::ENCODED_BYTES];
        out[..SERVER_HEADER_BYTES].copy_from_slice(&server_header(self.cluster, self.epoch));
        out[SERVER_HEADER_BYTES..].copy_from_slice(&member_bitmap(&self.survivors)?.to_le_bytes());
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let set = Self {
            cluster: reader.u8()?,
            epoch: reader.u32()?,
            survivors: members_from_bitmap(u64::from_le_bytes(reader.array()?)),
        };
        reader.finish()?;
        Ok(set)
    }
}

/// Round 3, user to server: a signature over the survivor set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencySignature {
    pub cluster: u8,
    pub epoch: Epoch,
    pub sender: NodeId,
    pub signature: [u8; ED25519_SIGNATURE_BYTES],
}

impl ConsistencySignature {
    pub const ENCODED_BYTES: usize = USER_HEADER_BYTES + ED25519_SIGNATURE_BYTES;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_BYTES);
        out.extend_from_slice(&user_header(self.cluster, self.epoch, self.sender));
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let signature = Self {
            cluster: reader.u8()?,
            epoch: reader.u32()?,
            sender: reader.u16()?,
            signature: reader.array()?,
        };
        reader.finish()?;
        Ok(signature)
    }
}

/// Round 3, server to one user: the signatures of the other survivors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencySignatures {
    pub cluster: u8,
    pub epoch: Epoch,
    pub entries: Vec<(NodeId, [u8; ED25519_SIGNATURE_BYTES])>,
}

impl ConsistencySignatures {
    pub fn encoded_len(entries: usize) -> usize {
        SERVER_HEADER_BYTES + 1 + entries * (2 + ED25519_SIGNATURE_BYTES)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.entries.len()));
        out.extend_from_slice(&server_header(self.cluster, self.epoch));
        out.push(count_byte(self.entries.len())?);
        for (signer, signature) in &self.entries {
            out.extend_from_slice(&signer.to_le_bytes());
            out.extend_from_slice(signature);
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let cluster = reader.u8()?;
        let epoch = reader.u32()?;
        let count = reader.u8()?;
        let mut entries = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            entries.push((reader.u16()?, reader.array()?));
        }
        reader.finish()?;
        Ok(Self {
            cluster,
            epoch,
            entries,
        })
    }
}

/// Round 4, user to server: one share for each user that shared keys. The
/// share is of the self-mask seed if that user survived and of its private
/// mask key if it dropped out; the survivor set says which.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmask {
    pub cluster: u8,
    pub epoch: Epoch,
    pub sender: NodeId,
    pub shares: Vec<(NodeId, Seed)>,
}

impl Unmask {
    pub fn encoded_len(shares: usize) -> usize {
        USER_HEADER_BYTES + 1 + shares * (2 + 32)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.shares.len()));
        out.extend_from_slice(&user_header(self.cluster, self.epoch, self.sender));
        out.push(count_byte(self.shares.len())?);
        for (dealer, value) in &self.shares {
            out.extend_from_slice(&dealer.to_le_bytes());
            out.extend_from_slice(value);
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut reader = Reader { input };
        let cluster = reader.u8()?;
        let epoch = reader.u32()?;
        let sender = reader.u16()?;
        let count = reader.u8()?;
        let mut shares = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            shares.push((reader.u16()?, reader.array()?));
        }
        reader.finish()?;
        Ok(Self {
            cluster,
            epoch,
            sender,
            shares,
        })
    }
}

fn pair_context(cluster: u8, epoch: Epoch, left: NodeId, right: NodeId) -> [u8; 9] {
    let (low, high) = (left.min(right), left.max(right));
    let mut out = [0u8; 9];
    out[0] = cluster;
    out[1..5].copy_from_slice(&epoch.to_le_bytes());
    out[5..7].copy_from_slice(&low.to_le_bytes());
    out[7..].copy_from_slice(&high.to_le_bytes());
    out
}

fn share_key(shared: &Seed, context: &[u8]) -> AeadKey {
    let mut key = [0u8; 16];
    kdf(shared, b"baseline/share-key", context, &mut key);
    key
}

fn pair_mask_seed(shared: &Seed, context: &[u8]) -> Seed {
    let mut seed = [0u8; 32];
    kdf(shared, b"baseline/pair-mask", context, &mut seed);
    seed
}

fn share_aad(dealer: NodeId, holder: NodeId) -> [u8; 4] {
    let mut out = [0u8; 4];
    out[..2].copy_from_slice(&dealer.to_le_bytes());
    out[2..].copy_from_slice(&holder.to_le_bytes());
    out
}

fn apply_mask(values: &mut [u32], seed: &Seed, epoch: Epoch, add: bool) {
    let mut stream = expand_mask(seed, epoch, values.len());
    for (value, mask) in values.iter_mut().zip(&stream) {
        *value = if add {
            value.wrapping_add(*mask)
        } else {
            value.wrapping_sub(*mask)
        };
    }
    stream.zeroize();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserStage {
    Advertised,
    Shared,
    Masked,
    Signed,
}

struct Peer {
    mask_key: [u8; X25519_PUBLIC_KEY_BYTES],
    share_key: AeadKey,
}

struct UserRound {
    epoch: Epoch,
    stage: UserStage,
    channel: DhKey,
    mask: DhKey,
    self_seed: Seed,
    peers: BTreeMap<NodeId, Peer>,
    own_shares: Option<(Seed, Seed)>,
    received: BTreeMap<NodeId, [u8; ENCRYPTED_SHARES_BYTES]>,
    survivors: Option<SurvivorSet>,
}

impl Drop for UserRound {
    fn drop(&mut self) {
        self.self_seed.zeroize();
        for peer in self.peers.values_mut() {
            peer.share_key.zeroize();
        }
        if let Some((key_share, seed_share)) = self.own_shares.as_mut() {
            key_share.zeroize();
            seed_share.zeroize();
        }
    }
}

/// A user of the protocol: here, a sensor.
pub struct User<'a> {
    id: NodeId,
    cluster: u8,
    threshold: usize,
    identity: &'a Ed25519Identity,
    directory: &'a ClassicalDirectory,
    last_epoch: Epoch,
    round: Option<UserRound>,
}

impl<'a> User<'a> {
    pub fn new(
        id: NodeId,
        cluster: u8,
        threshold: usize,
        identity: &'a Ed25519Identity,
        directory: &'a ClassicalDirectory,
    ) -> Result<Self> {
        member_id(id)?;
        let members = directory.members().len();
        if !directory.members().contains(&id) || threshold < 2 || threshold > members {
            return Err(Error::InvalidConfig("threshold must satisfy 2 <= t <= n"));
        }
        Ok(Self {
            id,
            cluster,
            threshold,
            identity,
            directory,
            last_epoch: 0,
            round: None,
        })
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    fn round(&mut self, epoch: Epoch, stage: UserStage) -> Result<&mut UserRound> {
        match self.round.as_mut() {
            Some(round) if round.epoch == epoch && round.stage == stage => Ok(round),
            _ => Err(Error::InvalidState),
        }
    }

    /// Round 0. Epochs strictly increase, so no key pair is used twice.
    pub fn advertise(&mut self, epoch: Epoch) -> Result<KeyAdvert> {
        if epoch <= self.last_epoch {
            return Err(Error::Replay);
        }
        self.last_epoch = epoch;
        self.round = None;
        let channel = DhKey::generate()?;
        let mask = DhKey::generate()?;
        let mut advert = KeyAdvert {
            cluster: self.cluster,
            epoch,
            sender: self.id,
            channel_key: channel.public_key(),
            mask_key: mask.public_key(),
            signature: [0u8; ED25519_SIGNATURE_BYTES],
        };
        advert.signature = self
            .identity
            .sign(&advert.signing_bytes())
            .try_into()
            .map_err(|_| Error::Authentication)?;
        self.round = Some(UserRound {
            epoch,
            stage: UserStage::Advertised,
            channel,
            mask,
            self_seed: [0u8; 32],
            peers: BTreeMap::new(),
            own_shares: None,
            received: BTreeMap::new(),
            survivors: None,
        });
        Ok(advert)
    }

    /// Round 1.
    pub fn share_keys(&mut self, list: &KeyList) -> Result<ShareBundle> {
        let (id, cluster, threshold, directory) =
            (self.id, self.cluster, self.threshold, self.directory);
        let round = self.round(list.epoch, UserStage::Advertised)?;
        let result = Self::share_keys_inner(id, cluster, threshold, directory, round, list);
        if result.is_err() {
            self.round = None;
        }
        result
    }

    fn share_keys_inner(
        id: NodeId,
        cluster: u8,
        threshold: usize,
        directory: &ClassicalDirectory,
        round: &mut UserRound,
        list: &KeyList,
    ) -> Result<ShareBundle> {
        if list.cluster != cluster {
            return Err(Error::RosterMismatch);
        }
        if list.entries.len() + 1 < threshold {
            return Err(Error::Threshold {
                got: list.entries.len() + 1,
                required: threshold,
            });
        }
        // Every public key of the aggregation must be distinct.
        let mut seen_keys = BTreeSet::new();
        seen_keys.insert(round.channel.public_key());
        seen_keys.insert(round.mask.public_key());
        let mut senders = BTreeSet::new();
        let mut messages = Vec::with_capacity(list.entries.len());
        let mut verifiers = Vec::with_capacity(list.entries.len());
        for entry in &list.entries {
            if entry.sender == id {
                return Err(Error::RosterMismatch);
            }
            if !senders.insert(entry.sender) {
                return Err(Error::DuplicateId);
            }
            if !seen_keys.insert(entry.channel_key) || !seen_keys.insert(entry.mask_key) {
                return Err(Error::Authentication);
            }
            messages.push(entry.signing_bytes());
            verifiers.push(directory.verifier(entry.sender)?);
        }
        // All signatures are verified, in one batch, before any key is used.
        if !verify_batch(
            &messages.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            &list
                .entries
                .iter()
                .map(|entry| entry.signature.as_slice())
                .collect::<Vec<_>>(),
            &verifiers,
        ) {
            return Err(Error::Authentication);
        }
        let mut peers = BTreeMap::new();
        for entry in &list.entries {
            let mut shared = round.channel.agree(&entry.channel_key)?;
            let peer = Peer {
                mask_key: entry.mask_key,
                share_key: share_key(
                    &shared,
                    &pair_context(cluster, list.epoch, id, entry.sender),
                ),
            };
            shared.zeroize();
            peers.insert(entry.sender, peer);
        }
        os_random(&mut round.self_seed)?;
        let mut xs = vec![member_id(id)?];
        for peer in peers.keys() {
            xs.push(member_id(*peer)?);
        }
        let threshold = u8::try_from(threshold).map_err(|_| Error::InvalidShare)?;
        let mut random = vec![0u8; 2 * usize::from(threshold - 1) * 32];
        os_random(&mut random)?;
        let (key_random, seed_random) = random.split_at(usize::from(threshold - 1) * 32);
        let mut mask_secret = round.mask.secret_bytes();
        let key_shares = split_at(&mask_secret, threshold, &xs, key_random);
        mask_secret.zeroize();
        let seed_shares = split_at(&round.self_seed, threshold, &xs, seed_random);
        random.zeroize();
        let (key_shares, seed_shares) = (key_shares?, seed_shares?);
        round.own_shares = Some((key_shares[0].value, seed_shares[0].value));
        let mut entries = Vec::with_capacity(peers.len());
        for ((peer, state), (key_share, seed_share)) in peers
            .iter()
            .zip(key_shares.iter().zip(&seed_shares).skip(1))
        {
            let mut plaintext = [0u8; 64];
            plaintext[..32].copy_from_slice(&key_share.value);
            plaintext[32..].copy_from_slice(&seed_share.value);
            let sealed = seal(
                &state.share_key,
                &nonce(cluster, id, 0, list.epoch, u32::from(*peer)),
                &share_aad(id, *peer),
                &plaintext,
            );
            plaintext.zeroize();
            entries.push(EncryptedShares {
                party: *peer,
                ciphertext: sealed?.try_into().map_err(|_| Error::InvalidFrame)?,
            });
        }
        round.peers = peers;
        round.stage = UserStage::Shared;
        Ok(ShareBundle {
            cluster,
            epoch: list.epoch,
            sender: id,
            entries,
        })
    }

    /// Round 2. The users that delivered shares are the ones this user masks
    /// against.
    pub fn mask(&mut self, deliveries: &ShareDeliveries, reading: &[u32]) -> Result<MaskedInput> {
        let (id, cluster, threshold) = (self.id, self.cluster, self.threshold);
        let round = self.round(deliveries.epoch, UserStage::Shared)?;
        let result = Self::mask_inner(id, cluster, threshold, round, deliveries, reading);
        if result.is_err() {
            self.round = None;
        }
        result
    }

    fn mask_inner(
        id: NodeId,
        cluster: u8,
        threshold: usize,
        round: &mut UserRound,
        deliveries: &ShareDeliveries,
        reading: &[u32],
    ) -> Result<MaskedInput> {
        if deliveries.cluster != cluster {
            return Err(Error::RosterMismatch);
        }
        if deliveries.entries.len() + 1 < threshold {
            return Err(Error::Threshold {
                got: deliveries.entries.len() + 1,
                required: threshold,
            });
        }
        let mut received = BTreeMap::new();
        for entry in &deliveries.entries {
            if !round.peers.contains_key(&entry.party) {
                return Err(Error::RosterMismatch);
            }
            if received.insert(entry.party, entry.ciphertext).is_some() {
                return Err(Error::DuplicateId);
            }
        }
        let mut masked = reading.to_vec();
        for peer in received.keys() {
            let mut shared = round.mask.agree(&round.peers[peer].mask_key)?;
            let mut seed =
                pair_mask_seed(&shared, &pair_context(cluster, deliveries.epoch, id, *peer));
            shared.zeroize();
            apply_mask(&mut masked, &seed, deliveries.epoch, *peer < id);
            seed.zeroize();
        }
        apply_mask(&mut masked, &round.self_seed, deliveries.epoch, true);
        round.received = received;
        round.stage = UserStage::Masked;
        Ok(MaskedInput {
            cluster,
            epoch: deliveries.epoch,
            sender: id,
            masked,
        })
    }

    /// Round 3.
    pub fn sign_survivors(&mut self, set: &SurvivorSet) -> Result<ConsistencySignature> {
        let (id, cluster, threshold, identity) =
            (self.id, self.cluster, self.threshold, self.identity);
        let round = self.round(set.epoch, UserStage::Masked)?;
        if set.cluster != cluster
            || !set.survivors.contains(&id)
            || set
                .survivors
                .iter()
                .any(|member| *member != id && !round.received.contains_key(member))
        {
            self.round = None;
            return Err(Error::RosterMismatch);
        }
        if set.survivors.len() < threshold {
            self.round = None;
            return Err(Error::Threshold {
                got: set.survivors.len(),
                required: threshold,
            });
        }
        let signature = identity
            .sign(&set.signing_bytes()?)
            .try_into()
            .map_err(|_| Error::Authentication)?;
        round.survivors = Some(set.clone());
        round.stage = UserStage::Signed;
        Ok(ConsistencySignature {
            cluster,
            epoch: set.epoch,
            sender: id,
            signature,
        })
    }

    /// Round 4. The user's secrets of the aggregation are erased on return,
    /// whatever the outcome.
    pub fn unmask(&mut self, signatures: &ConsistencySignatures) -> Result<Unmask> {
        let (id, cluster, threshold, directory) =
            (self.id, self.cluster, self.threshold, self.directory);
        self.round(signatures.epoch, UserStage::Signed)?;
        let round = self.round.take().ok_or(Error::InvalidState)?;
        let set = round.survivors.as_ref().ok_or(Error::InvalidState)?;
        if signatures.cluster != cluster {
            return Err(Error::RosterMismatch);
        }
        if signatures.entries.len() + 1 < threshold {
            return Err(Error::Threshold {
                got: signatures.entries.len() + 1,
                required: threshold,
            });
        }
        let message = set.signing_bytes()?;
        let mut signers = BTreeSet::new();
        let mut verifiers = Vec::with_capacity(signatures.entries.len());
        for (signer, _) in &signatures.entries {
            if *signer == id || !set.survivors.contains(signer) {
                return Err(Error::RosterMismatch);
            }
            if !signers.insert(*signer) {
                return Err(Error::DuplicateId);
            }
            verifiers.push(directory.verifier(*signer)?);
        }
        if !verify_batch(
            &vec![message.as_slice(); signatures.entries.len()],
            &signatures
                .entries
                .iter()
                .map(|(_, signature)| signature.as_slice())
                .collect::<Vec<_>>(),
            &verifiers,
        ) {
            return Err(Error::Authentication);
        }
        let (own_key_share, own_seed_share) = round.own_shares.ok_or(Error::InvalidState)?;
        let mut shares = Vec::with_capacity(round.received.len() + 1);
        shares.push((id, own_seed_share));
        for (dealer, ciphertext) in &round.received {
            let mut plaintext = open(
                &round.peers[dealer].share_key,
                &nonce(cluster, *dealer, 0, signatures.epoch, u32::from(id)),
                &share_aad(*dealer, id),
                ciphertext,
            )?;
            if plaintext.len() != 64 {
                return Err(Error::InvalidFrame);
            }
            let value: Seed = if set.survivors.contains(dealer) {
                plaintext[32..].try_into().unwrap()
            } else {
                plaintext[..32].try_into().unwrap()
            };
            plaintext.zeroize();
            shares.push((*dealer, value));
        }
        // A survivor never releases a share of its own private key.
        let _ = own_key_share;
        shares.sort_by_key(|(dealer, _)| *dealer);
        Ok(Unmask {
            cluster,
            epoch: signatures.epoch,
            sender: id,
            shares,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerStage {
    Idle,
    Advertising,
    Sharing,
    Collecting,
    Checking,
    Unmasking,
}

/// The server of the protocol: here, the gateway.
pub struct Server {
    cluster: u8,
    members: BTreeSet<NodeId>,
    threshold: usize,
    dimensions: usize,
    epoch: Epoch,
    stage: ServerStage,
    adverts: BTreeMap<NodeId, KeyAdvert>,
    bundles: BTreeMap<NodeId, BTreeMap<NodeId, [u8; ENCRYPTED_SHARES_BYTES]>>,
    inputs: BTreeMap<NodeId, Reading>,
    survivors: BTreeSet<NodeId>,
    signatures: BTreeMap<NodeId, [u8; ED25519_SIGNATURE_BYTES]>,
    signers: BTreeSet<NodeId>,
    unmasks: BTreeMap<NodeId, BTreeMap<NodeId, Seed>>,
}

impl Server {
    pub fn new(
        cluster: u8,
        members: impl IntoIterator<Item = NodeId>,
        threshold: usize,
        dimensions: usize,
    ) -> Result<Self> {
        let members: BTreeSet<NodeId> = members.into_iter().collect();
        for member in &members {
            member_id(*member)?;
        }
        if threshold < 2 || threshold > members.len() || dimensions == 0 {
            return Err(Error::InvalidConfig("threshold must satisfy 2 <= t <= n"));
        }
        Ok(Self {
            cluster,
            members,
            threshold,
            dimensions,
            epoch: 0,
            stage: ServerStage::Idle,
            adverts: BTreeMap::new(),
            bundles: BTreeMap::new(),
            inputs: BTreeMap::new(),
            survivors: BTreeSet::new(),
            signatures: BTreeMap::new(),
            signers: BTreeSet::new(),
            unmasks: BTreeMap::new(),
        })
    }

    fn expect(&self, stage: ServerStage, cluster: u8, epoch: Epoch) -> Result<()> {
        if self.stage != stage {
            return Err(Error::InvalidState);
        }
        if cluster != self.cluster || epoch != self.epoch {
            return Err(Error::RosterMismatch);
        }
        Ok(())
    }

    fn threshold_of(&mut self, got: usize) -> Result<()> {
        if got < self.threshold {
            self.stage = ServerStage::Idle;
            return Err(Error::Threshold {
                got,
                required: self.threshold,
            });
        }
        Ok(())
    }

    pub fn begin(&mut self, epoch: Epoch) -> Result<()> {
        if epoch <= self.epoch {
            return Err(Error::Replay);
        }
        self.epoch = epoch;
        self.stage = ServerStage::Advertising;
        self.adverts.clear();
        self.bundles.clear();
        self.inputs.clear();
        self.survivors.clear();
        self.signatures.clear();
        self.signers.clear();
        self.unmasks.clear();
        Ok(())
    }

    pub fn accept_advert(&mut self, advert: KeyAdvert) -> Result<()> {
        self.expect(ServerStage::Advertising, advert.cluster, advert.epoch)?;
        if !self.members.contains(&advert.sender) {
            return Err(Error::RosterMismatch);
        }
        if self.adverts.contains_key(&advert.sender) {
            return Err(Error::DuplicateId);
        }
        self.adverts.insert(advert.sender, advert);
        Ok(())
    }

    /// Fixes the users that advertised keys.
    pub fn close_adverts(&mut self) -> Result<BTreeSet<NodeId>> {
        if self.stage != ServerStage::Advertising {
            return Err(Error::InvalidState);
        }
        self.threshold_of(self.adverts.len())?;
        self.stage = ServerStage::Sharing;
        Ok(self.adverts.keys().copied().collect())
    }

    pub fn key_list_for(&self, user: NodeId) -> Result<KeyList> {
        if self.stage != ServerStage::Sharing || !self.adverts.contains_key(&user) {
            return Err(Error::InvalidState);
        }
        Ok(KeyList {
            cluster: self.cluster,
            epoch: self.epoch,
            entries: self
                .adverts
                .values()
                .filter(|advert| advert.sender != user)
                .cloned()
                .collect(),
        })
    }

    pub fn accept_bundle(&mut self, bundle: ShareBundle) -> Result<()> {
        self.expect(ServerStage::Sharing, bundle.cluster, bundle.epoch)?;
        if !self.adverts.contains_key(&bundle.sender) {
            return Err(Error::RosterMismatch);
        }
        if self.bundles.contains_key(&bundle.sender) {
            return Err(Error::DuplicateId);
        }
        let mut entries = BTreeMap::new();
        for entry in bundle.entries {
            if entries.insert(entry.party, entry.ciphertext).is_some() {
                return Err(Error::DuplicateId);
            }
        }
        let expected: BTreeSet<NodeId> = self
            .adverts
            .keys()
            .copied()
            .filter(|member| *member != bundle.sender)
            .collect();
        if entries.keys().copied().collect::<BTreeSet<_>>() != expected {
            return Err(Error::RosterMismatch);
        }
        self.bundles.insert(bundle.sender, entries);
        Ok(())
    }

    /// Fixes the users that shared keys.
    pub fn close_sharing(&mut self) -> Result<BTreeSet<NodeId>> {
        if self.stage != ServerStage::Sharing {
            return Err(Error::InvalidState);
        }
        self.threshold_of(self.bundles.len())?;
        self.stage = ServerStage::Collecting;
        Ok(self.bundles.keys().copied().collect())
    }

    pub fn deliveries_for(&self, user: NodeId) -> Result<ShareDeliveries> {
        if self.stage != ServerStage::Collecting || !self.bundles.contains_key(&user) {
            return Err(Error::InvalidState);
        }
        Ok(ShareDeliveries {
            cluster: self.cluster,
            epoch: self.epoch,
            entries: self
                .bundles
                .iter()
                .filter(|(dealer, _)| **dealer != user)
                .map(|(dealer, entries)| EncryptedShares {
                    party: *dealer,
                    ciphertext: entries[&user],
                })
                .collect(),
        })
    }

    pub fn accept_input(&mut self, input: MaskedInput) -> Result<()> {
        self.expect(ServerStage::Collecting, input.cluster, input.epoch)?;
        if !self.bundles.contains_key(&input.sender) || input.masked.len() != self.dimensions {
            return Err(Error::RosterMismatch);
        }
        if self.inputs.contains_key(&input.sender) {
            return Err(Error::DuplicateId);
        }
        self.inputs.insert(input.sender, input.masked);
        Ok(())
    }

    /// Fixes the survivors.
    pub fn close_inputs(&mut self) -> Result<SurvivorSet> {
        if self.stage != ServerStage::Collecting {
            return Err(Error::InvalidState);
        }
        self.threshold_of(self.inputs.len())?;
        self.survivors = self.inputs.keys().copied().collect();
        self.stage = ServerStage::Checking;
        Ok(SurvivorSet {
            cluster: self.cluster,
            epoch: self.epoch,
            survivors: self.survivors.clone(),
        })
    }

    pub fn accept_signature(&mut self, signature: ConsistencySignature) -> Result<()> {
        self.expect(ServerStage::Checking, signature.cluster, signature.epoch)?;
        if !self.survivors.contains(&signature.sender) {
            return Err(Error::RosterMismatch);
        }
        if self.signatures.contains_key(&signature.sender) {
            return Err(Error::DuplicateId);
        }
        self.signatures
            .insert(signature.sender, signature.signature);
        Ok(())
    }

    /// Fixes the users whose consistency signature arrived.
    pub fn close_signatures(&mut self) -> Result<BTreeSet<NodeId>> {
        if self.stage != ServerStage::Checking {
            return Err(Error::InvalidState);
        }
        self.threshold_of(self.signatures.len())?;
        self.signers = self.signatures.keys().copied().collect();
        self.stage = ServerStage::Unmasking;
        Ok(self.signers.clone())
    }

    pub fn signatures_for(&self, user: NodeId) -> Result<ConsistencySignatures> {
        if self.stage != ServerStage::Unmasking || !self.signers.contains(&user) {
            return Err(Error::InvalidState);
        }
        Ok(ConsistencySignatures {
            cluster: self.cluster,
            epoch: self.epoch,
            entries: self
                .signatures
                .iter()
                .filter(|(signer, _)| **signer != user)
                .map(|(signer, signature)| (*signer, *signature))
                .collect(),
        })
    }

    pub fn accept_unmask(&mut self, unmask: Unmask) -> Result<()> {
        self.expect(ServerStage::Unmasking, unmask.cluster, unmask.epoch)?;
        if !self.signers.contains(&unmask.sender) {
            return Err(Error::RosterMismatch);
        }
        if self.unmasks.contains_key(&unmask.sender) {
            return Err(Error::DuplicateId);
        }
        let mut shares = BTreeMap::new();
        for (dealer, value) in unmask.shares {
            if shares.insert(dealer, value).is_some() {
                return Err(Error::DuplicateId);
            }
        }
        if !shares.keys().eq(self.bundles.keys()) {
            return Err(Error::RosterMismatch);
        }
        self.unmasks.insert(unmask.sender, shares);
        Ok(())
    }

    fn reconstruct_for(&self, dealer: NodeId) -> Result<Seed> {
        let mut shares = Vec::with_capacity(self.threshold);
        for (holder, released) in self.unmasks.iter().take(self.threshold) {
            shares.push(Share {
                x: member_id(*holder)?,
                value: released[&dealer],
            });
        }
        reconstruct(
            &shares,
            u8::try_from(self.threshold).map_err(|_| Error::InvalidShare)?,
        )
    }

    /// Reconstructs every survivor's self-mask seed and every dropout's
    /// private mask key, recomputes the dropouts' pairwise masks and removes
    /// all of them from the sum of the survivors' inputs.
    pub fn finalize(&mut self) -> Result<Reading> {
        if self.stage != ServerStage::Unmasking {
            return Err(Error::InvalidState);
        }
        self.threshold_of(self.unmasks.len())?;
        self.stage = ServerStage::Idle;
        let mut sum = vec![0u32; self.dimensions];
        for input in self.inputs.values() {
            for (total, value) in sum.iter_mut().zip(input) {
                *total = total.wrapping_add(*value);
            }
        }
        for survivor in &self.survivors {
            let mut seed = self.reconstruct_for(*survivor)?;
            apply_mask(&mut sum, &seed, self.epoch, false);
            seed.zeroize();
        }
        let dropouts: Vec<NodeId> = self
            .bundles
            .keys()
            .copied()
            .filter(|member| !self.survivors.contains(member))
            .collect();
        for dropout in dropouts {
            let mut secret = self.reconstruct_for(dropout)?;
            let key = RecoveredDhKey::from_secret_bytes(secret);
            secret.zeroize();
            for survivor in &self.survivors {
                let mut shared = key.agree(&self.adverts[survivor].mask_key)?;
                let mut seed = pair_mask_seed(
                    &shared,
                    &pair_context(self.cluster, self.epoch, dropout, *survivor),
                );
                shared.zeroize();
                // The survivor added this mask if the dropout has the lower
                // identifier and subtracted it otherwise.
                apply_mask(&mut sum, &seed, self.epoch, dropout > *survivor);
                seed.zeroize();
            }
        }
        Ok(sum)
    }
}

/// Bytes one user sends and receives in one aggregation, object by object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpochBytes {
    pub uplink: Vec<usize>,
    pub downlink: Vec<usize>,
}

/// What a complete aggregation produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochOutcome {
    pub aggregate: Reading,
    pub survivors: BTreeSet<NodeId>,
    /// Objects of the lowest-numbered survivor.
    pub bytes: EpochBytes,
}

/// Runs one aggregation with every object passing through its wire encoding.
/// The users in `lost` share keys and then fall silent: their masked input
/// never arrives. `on_user` receives the time each step of each user took and
/// `on_server` the server's total, in nanoseconds, for measurement.
pub fn run_epoch(
    users: &mut [User<'_>],
    server: &mut Server,
    epoch: Epoch,
    readings: &[Reading],
    lost: &BTreeSet<NodeId>,
    mut on_user: impl FnMut(NodeId, &'static str, u64),
    mut on_server: impl FnMut(u64),
) -> Result<EpochOutcome> {
    use std::time::Instant;
    fn timed<T>(f: impl FnOnce() -> Result<T>) -> Result<(T, u64)> {
        let start = Instant::now();
        let value = f()?;
        Ok((value, start.elapsed().as_nanos() as u64))
    }
    if users.len() != readings.len() {
        return Err(Error::RosterMismatch);
    }
    let reporter = users
        .iter()
        .map(User::id)
        .find(|id| !lost.contains(id))
        .ok_or(Error::RosterMismatch)?;
    let mut bytes = EpochBytes::default();
    let mut server_ns = 0u64;

    // Round 0.
    let (_, ns) = timed(|| server.begin(epoch))?;
    server_ns += ns;
    for user in users.iter_mut() {
        let (wire, ns) = timed(|| Ok(user.advertise(epoch)?.encode()))?;
        on_user(user.id(), "advertise", ns);
        if user.id() == reporter {
            bytes.uplink.push(wire.len());
        }
        let (_, ns) = timed(|| server.accept_advert(KeyAdvert::decode(&wire)?))?;
        server_ns += ns;
    }
    let (_, ns) = timed(|| server.close_adverts())?;
    server_ns += ns;

    // Round 1.
    for user in users.iter_mut() {
        let id = user.id();
        let (wire, ns) = timed(|| server.key_list_for(id)?.encode())?;
        server_ns += ns;
        if id == reporter {
            bytes.downlink.push(wire.len());
        }
        let (wire, ns) = timed(|| user.share_keys(&KeyList::decode(&wire)?)?.encode())?;
        on_user(id, "share_keys", ns);
        if id == reporter {
            bytes.uplink.push(wire.len());
        }
        let (_, ns) = timed(|| server.accept_bundle(ShareBundle::decode(&wire)?))?;
        server_ns += ns;
    }
    let (_, ns) = timed(|| server.close_sharing())?;
    server_ns += ns;

    // Round 2.
    for (user, reading) in users.iter_mut().zip(readings) {
        let id = user.id();
        let (wire, ns) = timed(|| server.deliveries_for(id)?.encode())?;
        server_ns += ns;
        if id == reporter {
            bytes.downlink.push(wire.len());
        }
        let (wire, ns) = timed(|| {
            Ok(user
                .mask(&ShareDeliveries::decode(&wire)?, reading)?
                .encode())
        })?;
        on_user(id, "mask", ns);
        if id == reporter {
            bytes.uplink.push(wire.len());
        }
        if !lost.contains(&id) {
            let (_, ns) = timed(|| server.accept_input(MaskedInput::decode(&wire)?))?;
            server_ns += ns;
        }
    }
    let (survivor_wire, ns) = timed(|| server.close_inputs()?.encode())?;
    server_ns += ns;
    let survivors = SurvivorSet::decode(&survivor_wire)?.survivors;
    bytes.downlink.push(survivor_wire.len());

    // Round 3.
    for user in users.iter_mut().filter(|user| !lost.contains(&user.id())) {
        let (wire, ns) = timed(|| {
            Ok(user
                .sign_survivors(&SurvivorSet::decode(&survivor_wire)?)?
                .encode())
        })?;
        on_user(user.id(), "sign_survivors", ns);
        if user.id() == reporter {
            bytes.uplink.push(wire.len());
        }
        let (_, ns) = timed(|| server.accept_signature(ConsistencySignature::decode(&wire)?))?;
        server_ns += ns;
    }
    let (_, ns) = timed(|| server.close_signatures())?;
    server_ns += ns;

    // Round 4.
    for user in users.iter_mut().filter(|user| !lost.contains(&user.id())) {
        let id = user.id();
        let (wire, ns) = timed(|| server.signatures_for(id)?.encode())?;
        server_ns += ns;
        if id == reporter {
            bytes.downlink.push(wire.len());
        }
        let (wire, ns) = timed(|| {
            user.unmask(&ConsistencySignatures::decode(&wire)?)?
                .encode()
        })?;
        on_user(id, "unmask", ns);
        if id == reporter {
            bytes.uplink.push(wire.len());
        }
        let (_, ns) = timed(|| server.accept_unmask(Unmask::decode(&wire)?))?;
        server_ns += ns;
    }
    let (aggregate, ns) = timed(|| server.finalize())?;
    server_ns += ns;
    on_server(server_ns);
    Ok(EpochOutcome {
        aggregate,
        survivors,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Cluster {
        identities: BTreeMap<NodeId, Ed25519Identity>,
        directory: ClassicalDirectory,
    }

    fn cluster(n: NodeId) -> Cluster {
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
        Cluster {
            identities,
            directory,
        }
    }

    fn users(cluster: &Cluster, threshold: usize) -> Vec<User<'_>> {
        cluster
            .identities
            .iter()
            .map(|(id, identity)| {
                User::new(*id, 1, threshold, identity, &cluster.directory).unwrap()
            })
            .collect()
    }

    fn readings(n: usize) -> Vec<Reading> {
        (0..n)
            .map(|i| vec![i as u32 + 1, 2, 3, 0xffff_fff0])
            .collect()
    }

    fn sum(readings: &[Reading], lost: &BTreeSet<NodeId>) -> Reading {
        let mut total = vec![0u32; 4];
        for (index, reading) in readings.iter().enumerate() {
            if !lost.contains(&(index as NodeId + 1)) {
                for (t, v) in total.iter_mut().zip(reading) {
                    *t = t.wrapping_add(*v);
                }
            }
        }
        total
    }

    fn run(n: NodeId, threshold: usize, lost: &[NodeId]) -> Result<(EpochOutcome, Reading)> {
        let c = cluster(n);
        let mut users = users(&c, threshold);
        let mut server = Server::new(1, 1..=n, threshold, 4)?;
        let lost: BTreeSet<NodeId> = lost.iter().copied().collect();
        let readings = readings(usize::from(n));
        let outcome = run_epoch(
            &mut users,
            &mut server,
            1,
            &readings,
            &lost,
            |_, _, _| {},
            |_| {},
        )?;
        Ok((outcome, sum(&readings, &lost)))
    }

    #[test]
    fn the_sum_is_exact_with_every_user_present() {
        let (outcome, expected) = run(5, 4, &[]).unwrap();
        assert_eq!(outcome.aggregate, expected);
        assert_eq!(outcome.survivors.len(), 5);
    }

    #[test]
    fn dropouts_are_recovered_wherever_their_identifiers_fall() {
        for lost in [
            vec![1],
            vec![5],
            vec![3],
            vec![1, 5],
            vec![2, 3],
            vec![4, 5],
        ] {
            let (outcome, expected) = run(5, 3, &lost).unwrap();
            assert_eq!(outcome.aggregate, expected, "lost {lost:?}");
            assert_eq!(outcome.survivors.len(), 5 - lost.len());
        }
    }

    #[test]
    fn the_normative_profile_survives_ten_dropouts() {
        let lost: Vec<NodeId> = (23..=32).collect();
        let (outcome, expected) = run(32, 22, &lost).unwrap();
        assert_eq!(outcome.aggregate, expected);
    }

    #[test]
    fn identifiers_at_the_top_of_the_range_work() {
        let identities: BTreeMap<NodeId, Ed25519Identity> = [1, 2, 63, 64]
            .into_iter()
            .map(|id| (id, Ed25519Identity::generate().unwrap()))
            .collect();
        let directory = ClassicalDirectory::new(
            identities
                .iter()
                .map(|(id, identity)| (*id, identity.verifier()))
                .collect(),
        )
        .unwrap();
        let mut users: Vec<User<'_>> = identities
            .iter()
            .map(|(id, identity)| User::new(*id, 1, 3, identity, &directory).unwrap())
            .collect();
        let mut server = Server::new(1, [1, 2, 63, 64], 3, 4).unwrap();
        let readings = readings(4);
        let lost: BTreeSet<NodeId> = [64].into_iter().collect();
        let outcome = run_epoch(
            &mut users,
            &mut server,
            1,
            &readings,
            &lost,
            |_, _, _| {},
            |_| {},
        )
        .unwrap();
        let mut expected = vec![0u32; 4];
        for reading in &readings[..3] {
            for (t, v) in expected.iter_mut().zip(reading) {
                *t = t.wrapping_add(*v);
            }
        }
        assert_eq!(outcome.aggregate, expected);
    }

    #[test]
    fn too_many_dropouts_end_the_aggregation() {
        assert!(matches!(
            run(5, 4, &[4, 5]),
            Err(Error::Threshold {
                got: 3,
                required: 4
            })
        ));
    }

    #[test]
    fn consecutive_epochs_use_fresh_keys() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let first = users[0].advertise(1).unwrap();
        let second = users[0].advertise(2).unwrap();
        assert_ne!(first.channel_key, second.channel_key);
        assert_ne!(first.mask_key, second.mask_key);
        assert_eq!(users[0].advertise(2).err(), Some(Error::Replay));
    }

    #[test]
    fn the_masked_input_hides_the_reading() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let mut server = Server::new(1, 1..=4, 3, 4).unwrap();
        server.begin(1).unwrap();
        for user in users.iter_mut() {
            server.accept_advert(user.advertise(1).unwrap()).unwrap();
        }
        server.close_adverts().unwrap();
        for user in users.iter_mut() {
            let list = server.key_list_for(user.id()).unwrap();
            server
                .accept_bundle(user.share_keys(&list).unwrap())
                .unwrap();
        }
        server.close_sharing().unwrap();
        let deliveries = server.deliveries_for(1).unwrap();
        let masked = users[0].mask(&deliveries, &[7, 7, 7, 7]).unwrap();
        assert_ne!(masked.masked, vec![7, 7, 7, 7]);
    }

    #[test]
    fn a_forged_key_advertisement_is_refused() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let mut server = Server::new(1, 1..=4, 3, 4).unwrap();
        server.begin(1).unwrap();
        for user in users.iter_mut() {
            let mut advert = user.advertise(1).unwrap();
            if advert.sender == 3 {
                // The server replaces a user's mask key with one of its own.
                advert.mask_key = DhKey::generate().unwrap().public_key();
            }
            server.accept_advert(advert).unwrap();
        }
        server.close_adverts().unwrap();
        let list = server.key_list_for(1).unwrap();
        assert_eq!(
            users[0].share_keys(&list).err(),
            Some(Error::Authentication)
        );
    }

    #[test]
    fn a_survivor_set_that_names_a_user_who_never_shared_is_refused() {
        let c = cluster(5);
        let mut users = users(&c, 3);
        let mut server = Server::new(1, 1..=5, 3, 4).unwrap();
        server.begin(1).unwrap();
        for user in users.iter_mut().take(4) {
            server.accept_advert(user.advertise(1).unwrap()).unwrap();
        }
        server.close_adverts().unwrap();
        for user in users.iter_mut().take(4) {
            let list = server.key_list_for(user.id()).unwrap();
            server
                .accept_bundle(user.share_keys(&list).unwrap())
                .unwrap();
        }
        server.close_sharing().unwrap();
        for user in users.iter_mut().take(4) {
            let deliveries = server.deliveries_for(user.id()).unwrap();
            let input = user.mask(&deliveries, &[1, 2, 3, 4]).unwrap();
            server.accept_input(input).unwrap();
        }
        let mut set = server.close_inputs().unwrap();
        set.survivors.insert(5);
        assert_eq!(
            users[0].sign_survivors(&set).err(),
            Some(Error::RosterMismatch)
        );
    }

    #[test]
    fn a_signature_over_another_survivor_set_is_refused() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let mut server = Server::new(1, 1..=4, 3, 4).unwrap();
        server.begin(1).unwrap();
        for user in users.iter_mut() {
            server.accept_advert(user.advertise(1).unwrap()).unwrap();
        }
        server.close_adverts().unwrap();
        for user in users.iter_mut() {
            let list = server.key_list_for(user.id()).unwrap();
            server
                .accept_bundle(user.share_keys(&list).unwrap())
                .unwrap();
        }
        server.close_sharing().unwrap();
        for user in users.iter_mut() {
            let deliveries = server.deliveries_for(user.id()).unwrap();
            let input = user.mask(&deliveries, &[1, 2, 3, 4]).unwrap();
            server.accept_input(input).unwrap();
        }
        let set = server.close_inputs().unwrap();
        // The server shows user 4 a smaller survivor set and relays its
        // signature to the others.
        let mut smaller = set.clone();
        smaller.survivors.remove(&3);
        for user in users.iter_mut() {
            let shown = if user.id() == 4 { &smaller } else { &set };
            let signature = user.sign_survivors(shown).unwrap();
            server.accept_signature(signature).unwrap();
        }
        server.close_signatures().unwrap();
        let signatures = server.signatures_for(1).unwrap();
        assert_eq!(
            users[0].unmask(&signatures).err(),
            Some(Error::Authentication)
        );
        // The refusal spent the aggregation for that user.
        assert_eq!(
            users[0].unmask(&signatures).err(),
            Some(Error::InvalidState)
        );
    }

    #[test]
    fn a_step_out_of_order_is_refused() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let set = SurvivorSet {
            cluster: 1,
            epoch: 1,
            survivors: (1..=4).collect(),
        };
        assert_eq!(
            users[0].sign_survivors(&set).err(),
            Some(Error::InvalidState)
        );
        users[0].advertise(1).unwrap();
        assert_eq!(
            users[0].sign_survivors(&set).err(),
            Some(Error::InvalidState)
        );
    }

    #[test]
    fn wire_encodings_round_trip_and_have_the_stated_sizes() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let mut server = Server::new(1, 1..=4, 3, 4).unwrap();
        server.begin(9).unwrap();
        let mut advert_len = 0;
        for user in users.iter_mut() {
            let advert = user.advertise(9).unwrap();
            let wire = advert.encode();
            advert_len = wire.len();
            assert_eq!(KeyAdvert::decode(&wire).unwrap(), advert);
            server.accept_advert(advert).unwrap();
        }
        assert_eq!(advert_len, KeyAdvert::ENCODED_BYTES);
        server.close_adverts().unwrap();
        for user in users.iter_mut() {
            let list = server.key_list_for(user.id()).unwrap();
            let wire = list.encode().unwrap();
            assert_eq!(wire.len(), KeyList::encoded_len(3));
            assert_eq!(KeyList::decode(&wire).unwrap(), list);
            let bundle = user.share_keys(&list).unwrap();
            let wire = bundle.encode().unwrap();
            assert_eq!(wire.len(), ShareBundle::encoded_len(3));
            assert_eq!(ShareBundle::decode(&wire).unwrap(), bundle);
            assert!(ShareBundle::decode(&wire[..wire.len() - 1]).is_err());
            server.accept_bundle(bundle).unwrap();
        }
        server.close_sharing().unwrap();
        for user in users.iter_mut() {
            let deliveries = server.deliveries_for(user.id()).unwrap();
            let wire = deliveries.encode().unwrap();
            assert_eq!(wire.len(), ShareDeliveries::encoded_len(3));
            assert_eq!(ShareDeliveries::decode(&wire).unwrap(), deliveries);
            let input = user.mask(&deliveries, &[1, 2, 3, 4]).unwrap();
            let wire = input.encode();
            assert_eq!(wire.len(), MaskedInput::encoded_len(4));
            assert_eq!(MaskedInput::decode(&wire).unwrap(), input);
            server.accept_input(input).unwrap();
        }
        let set = server.close_inputs().unwrap();
        let wire = set.encode().unwrap();
        assert_eq!(wire.len(), SurvivorSet::ENCODED_BYTES);
        assert_eq!(SurvivorSet::decode(&wire).unwrap(), set);
        for user in users.iter_mut() {
            let signature = user.sign_survivors(&set).unwrap();
            let wire = signature.encode();
            assert_eq!(wire.len(), ConsistencySignature::ENCODED_BYTES);
            assert_eq!(ConsistencySignature::decode(&wire).unwrap(), signature);
            server.accept_signature(signature).unwrap();
        }
        server.close_signatures().unwrap();
        for user in users.iter_mut() {
            let signatures = server.signatures_for(user.id()).unwrap();
            let wire = signatures.encode().unwrap();
            assert_eq!(wire.len(), ConsistencySignatures::encoded_len(3));
            assert_eq!(ConsistencySignatures::decode(&wire).unwrap(), signatures);
            let unmask = user.unmask(&signatures).unwrap();
            let wire = unmask.encode().unwrap();
            assert_eq!(wire.len(), Unmask::encoded_len(4));
            assert_eq!(Unmask::decode(&wire).unwrap(), unmask);
            server.accept_unmask(unmask).unwrap();
        }
        assert_eq!(server.finalize().unwrap(), vec![4, 8, 12, 16]);
    }

    /// The protocol of Bonawitz et al. does not commit to shares. A wrong
    /// share is not detected: the sum is silently wrong. GarudaNet rejects
    /// the release instead. The test records the difference.
    #[test]
    fn a_wrong_share_yields_a_wrong_sum_without_an_error() {
        let c = cluster(4);
        let mut users = users(&c, 3);
        let mut server = Server::new(1, 1..=4, 3, 4).unwrap();
        server.begin(1).unwrap();
        for user in users.iter_mut() {
            server.accept_advert(user.advertise(1).unwrap()).unwrap();
        }
        server.close_adverts().unwrap();
        for user in users.iter_mut() {
            let list = server.key_list_for(user.id()).unwrap();
            server
                .accept_bundle(user.share_keys(&list).unwrap())
                .unwrap();
        }
        server.close_sharing().unwrap();
        for user in users.iter_mut() {
            let deliveries = server.deliveries_for(user.id()).unwrap();
            let input = user.mask(&deliveries, &[1, 2, 3, 4]).unwrap();
            server.accept_input(input).unwrap();
        }
        let set = server.close_inputs().unwrap();
        for user in users.iter_mut() {
            let signature = user.sign_survivors(&set).unwrap();
            server.accept_signature(signature).unwrap();
        }
        server.close_signatures().unwrap();
        for user in users.iter_mut() {
            let signatures = server.signatures_for(user.id()).unwrap();
            let mut unmask = user.unmask(&signatures).unwrap();
            if unmask.sender == 1 {
                unmask.shares[2].1[0] ^= 1;
            }
            server.accept_unmask(unmask).unwrap();
        }
        assert_ne!(server.finalize().unwrap(), vec![4, 8, 12, 16]);
    }
}
