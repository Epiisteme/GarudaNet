//! Double-masked secure aggregation with epoch-scoped secrets.
//!
//! The construction follows Bonawitz et al. (CCS 2017) with two changes that
//! matter for a post-quantum sensor network. Pairwise secrets come from an
//! authenticated ML-KEM exchange between sensors (`mask_keys`), not from a
//! Diffie-Hellman agreement, and every value that can be revealed during
//! dropout recovery is scoped to one epoch.
//!
//! Per epoch each node deals two Shamir-shared secrets to the roster:
//!
//! * a fresh self-mask seed `b`, reconstructed only for survivors, and
//! * a fresh recovery seed `a`, reconstructed only for dropouts. Together
//!   with public per-peer hints it yields the dropout's pairwise mask seeds
//!   for this epoch and nothing else.
//!
//! The long-lived pairwise roots never leave the two nodes that share them.
//! A node that drops out in one epoch and returns in the next is therefore
//! masked by pairwise seeds the aggregator has never seen.
//!
//! A node releases shares once per epoch, only for a roster that names it
//! as a survivor, names exactly the participant set it masked against, and
//! that at least `threshold` survivors have echoed to it under pairwise
//! keys. The echo is what makes all honest releases refer to one roster.
//! Without it an aggregator can show different rosters to different nodes
//! and combine their releases to unmask a third node, even though no single
//! node ever sees both of its own secrets revealed. With `n` members,
//! threshold `t` and `c` colluding members, privacy holds whenever
//! `2t > n + c`. The rules, the bound and the attacks that follow from
//! removing any one rule are model checked in
//! `security/tla/GarudaNetSecAgg.tla`; the security definition and proof
//! are in `security/secagg-privacy.md`.

use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    crypto::{
        AeadKey, ct_eq, epoch_seed, expand_mask, hash, kdf, mac, nonce, open, os_random, seal,
    },
    error::{Error, Result},
    join::Cursor,
    shamir::{
        ReconstructionPlan, Share, ShareCommitments, commit, reconstruct_verified,
        share_commitment, split_at,
    },
};

/// Member identifiers double as Shamir abscissae and bitmap positions.
pub const MAX_MEMBER_ID: NodeId = 64;
pub const EPOCH_CONTEXT_BYTES: usize = 10;
pub const SEALED_SHARE_BYTES: usize = 80;
pub const ECHO_TAG_BYTES: usize = 16;
const SHARE_PAIR_BYTES: usize = 64;
const SHARE_DIRECTION: u8 = 2;

/// Source of secret randomness for seeds and polynomial coefficients.
pub trait Entropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<()>;
}

/// Operating-system entropy. Embedded ports substitute a health-tested TRNG.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<()> {
        os_random(output)
    }
}

/// Public parameters that scope every derived key, share and commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochContext {
    pub cluster: u8,
    pub generation: u32,
    pub epoch: Epoch,
    pub threshold: u8,
}

impl EpochContext {
    pub fn encode(&self) -> [u8; EPOCH_CONTEXT_BYTES] {
        let mut out = [0u8; EPOCH_CONTEXT_BYTES];
        out[0] = self.cluster;
        out[1..5].copy_from_slice(&self.generation.to_le_bytes());
        out[5..9].copy_from_slice(&self.epoch.to_le_bytes());
        out[9] = self.threshold;
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let context = Self::read(&mut cursor)?;
        cursor.finish()?;
        Ok(context)
    }

    fn read(cursor: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self {
            cluster: cursor.u8()?,
            generation: cursor.u32()?,
            epoch: cursor.u32()?,
            threshold: cursor.u8()?,
        })
    }
}

/// The two secrets a node shares in every epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SecretKind {
    /// Self-mask seed `b`. Reconstructed only for survivors.
    SelfMask = 1,
    /// Pairwise recovery seed `a`. Reconstructed only for dropouts.
    Recovery = 2,
}

fn share_x(node: NodeId) -> Result<u8> {
    if (1..=MAX_MEMBER_ID).contains(&node) {
        Ok(node as u8)
    } else {
        Err(Error::InvalidConfig("member ids must be 1..=64"))
    }
}

/// Canonical 64-bit encoding of a member set.
pub fn member_bitmap(set: &BTreeSet<NodeId>) -> Result<u64> {
    let mut bitmap = 0u64;
    for &node in set {
        bitmap |= 1u64 << (share_x(node)? - 1);
    }
    Ok(bitmap)
}

fn members_from_bitmap(bitmap: u64) -> BTreeSet<NodeId> {
    (1..=MAX_MEMBER_ID)
        .filter(|node| bitmap & (1u64 << (node - 1)) != 0)
        .collect()
}

/// Shared threshold rule: `2 <= t <= n` and `2t > n`.
pub fn validate_threshold(members: usize, threshold: usize) -> Result<()> {
    if threshold < 2 || threshold > members || 2 * threshold <= members || threshold > 255 {
        return Err(Error::InvalidConfig("invalid aggregation threshold"));
    }
    Ok(())
}

/// Largest number of colluding members, in addition to the aggregator and
/// gateway, for which input privacy holds: the largest `c` with `2t > n + c`.
pub fn collusion_bound(members: usize, threshold: usize) -> usize {
    (2 * threshold).saturating_sub(members + 1)
}

fn share_context(kind: SecretKind, context: &EpochContext, dealer: NodeId) -> [u8; 13] {
    let mut out = [0u8; 13];
    out[0] = kind as u8;
    out[1..11].copy_from_slice(&context.encode());
    out[11..].copy_from_slice(&dealer.to_le_bytes());
    out
}

fn directional_context(context: &EpochContext, sender: NodeId, recipient: NodeId) -> [u8; 14] {
    let mut out = [0u8; 14];
    out[..10].copy_from_slice(&context.encode());
    out[10..12].copy_from_slice(&sender.to_le_bytes());
    out[12..].copy_from_slice(&recipient.to_le_bytes());
    out
}

/// Epoch-scoped pairwise mask seed. Both ends derive it from their root.
/// Revealing it for one epoch reveals nothing about any other epoch.
fn pair_mask_seed(root: &Seed, context: &EpochContext) -> Seed {
    epoch_seed(root, b"EPICWSN-v1/pair-mask", context.epoch)
}

fn share_wrap_key(
    root: &Seed,
    context: &EpochContext,
    sender: NodeId,
    recipient: NodeId,
) -> AeadKey {
    let mut key = [0u8; 16];
    kdf(
        root,
        b"share-wrap",
        &directional_context(context, sender, recipient),
        &mut key,
    );
    key
}

fn echo_key(root: &Seed, context: &EpochContext, sender: NodeId, recipient: NodeId) -> Seed {
    let mut key = [0u8; 32];
    kdf(
        root,
        b"roster-echo",
        &directional_context(context, sender, recipient),
        &mut key,
    );
    key
}

fn echo_tag(key: &Seed, roster_digest: &Digest) -> [u8; ECHO_TAG_BYTES] {
    let full = mac(key, b"roster-echo", roster_digest);
    let mut tag = [0u8; ECHO_TAG_BYTES];
    tag.copy_from_slice(&full[..ECHO_TAG_BYTES]);
    tag
}

fn recovery_pad(
    recovery_seed: &Seed,
    context: &EpochContext,
    dealer: NodeId,
    peer: NodeId,
) -> Seed {
    let mut pad = [0u8; 32];
    kdf(
        recovery_seed,
        b"pair-recovery-pad",
        &directional_context(context, dealer, peer),
        &mut pad,
    );
    pad
}

fn xor_seed(left: &Seed, right: &Seed) -> Seed {
    let mut out = [0u8; 32];
    for (byte, (a, b)) in out.iter_mut().zip(left.iter().zip(right)) {
        *byte = a ^ b;
    }
    out
}

fn share_wrap_aad(context: &EpochContext, sender: NodeId, recipient: NodeId) -> Vec<u8> {
    let mut aad = b"EPICWSN-v1/share-wrap".to_vec();
    aad.extend_from_slice(&directional_context(context, sender, recipient));
    aad
}

/// Long-lived pairwise roots of one node for one mask-key generation. They
/// are produced by `mask_keys::MaskKeySetup` and are never transmitted,
/// shared or revealed. All per-epoch keys are derived from them.
pub struct PairwiseRoots {
    cluster: u8,
    generation: u32,
    node: NodeId,
    roots: BTreeMap<NodeId, Seed>,
}

impl PairwiseRoots {
    pub fn new(
        cluster: u8,
        generation: u32,
        node: NodeId,
        roots: BTreeMap<NodeId, Seed>,
    ) -> Result<Self> {
        share_x(node)?;
        if roots.is_empty() || roots.contains_key(&node) {
            return Err(Error::InvalidConfig(
                "pairwise roots must cover peers and exclude the owner",
            ));
        }
        for peer in roots.keys() {
            share_x(*peer)?;
        }
        Ok(Self {
            cluster,
            generation,
            node,
            roots,
        })
    }

    pub fn cluster(&self) -> u8 {
        self.cluster
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn node(&self) -> NodeId {
        self.node
    }

    pub fn peers(&self) -> BTreeSet<NodeId> {
        self.roots.keys().copied().collect()
    }

    fn root(&self, peer: NodeId) -> Result<&Seed> {
        self.roots.get(&peer).ok_or(Error::RosterMismatch)
    }

    /// Provisions these roots into an embedded core root table, as a
    /// device would after mask-key establishment. The table must belong to
    /// the same node, cluster and generation and must still be empty.
    pub fn install_into<const M: usize>(
        &self,
        table: &mut garudanet_core::RootTable<M>,
    ) -> Result<()> {
        use garudanet_core::PairwiseRoots as _;
        if table.node() != self.node
            || table.cluster() != self.cluster
            || table.generation() != self.generation
            || table.peers() != 0
        {
            return Err(Error::InvalidConfig("root table belongs to another node"));
        }
        // Checked before the first root is written: a table is provisioned
        // completely or not at all.
        if self.roots.keys().any(|peer| usize::from(*peer) > M) {
            return Err(Error::InvalidConfig("root table cannot hold this roster"));
        }
        for (peer, root) in &self.roots {
            table
                .install(*peer, root)
                .map_err(|_| Error::InvalidConfig("root table cannot hold this roster"))?;
        }
        Ok(())
    }
}

impl Drop for PairwiseRoots {
    fn drop(&mut self) {
        self.roots.values_mut().for_each(Seed::zeroize);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub node: NodeId,
    pub masked: Reading,
    pub commitment: Digest,
}

impl Submission {
    pub fn encoded_len(dimensions: usize) -> usize {
        1 + 4 * dimensions + 32
    }

    /// Wire encoding of a masked input: dimension count, masked values,
    /// integrity checksum. The submitting node is named by the frame that
    /// carries it, not by the object.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let dimensions = u8::try_from(self.masked.len()).map_err(|_| Error::InvalidFrame)?;
        let mut out = Vec::with_capacity(Self::encoded_len(self.masked.len()));
        out.push(dimensions);
        for value in &self.masked {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&self.commitment);
        Ok(out)
    }

    /// Decodes a masked input received from `node`.
    pub fn decode(node: NodeId, input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let dimensions = usize::from(cursor.u8()?);
        let mut masked = Vec::with_capacity(dimensions);
        for _ in 0..dimensions {
            masked.push(cursor.u32()?);
        }
        let commitment = cursor.array()?;
        cursor.finish()?;
        Ok(Self {
            node,
            masked,
            commitment,
        })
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

/// Integrity checksum over a masked vector. It is not a hiding commitment to
/// the reading; the masks provide the hiding.
pub fn commitment(node: NodeId, epoch: Epoch, masked: &[u32]) -> Digest {
    let bytes: Vec<u8> = masked.iter().flat_map(|v| v.to_le_bytes()).collect();
    hash(&[b"commit", &epoch.to_le_bytes(), &node.to_le_bytes(), &bytes])
}

fn apply_stream(values: &mut [u32], seed: &Seed, epoch: Epoch, add: bool) {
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

/// Masking arithmetic over `Z_2^32`. `pair_seeds` are epoch-scoped pairwise
/// seeds; the lower identifier of each pair subtracts and the higher adds.
/// Protocol code reaches this through [`SecAggNode::mask`], which enforces
/// the single-use rules that make the masks one-time.
pub fn mask_reading(
    node: NodeId,
    epoch: Epoch,
    reading: &[u32],
    self_mask_seed: &Seed,
    pair_seeds: &BTreeMap<NodeId, Seed>,
) -> Submission {
    let mut masked = reading.to_vec();
    for (peer, seed) in pair_seeds {
        apply_stream(&mut masked, seed, epoch, *peer < node);
    }
    apply_stream(&mut masked, self_mask_seed, epoch, true);
    let commitment = commitment(node, epoch, &masked);
    Submission {
        node,
        masked,
        commitment,
    }
}

/// Removes masks from a survivor sum and fails closed on any gap.
///
/// `participants` is the set every survivor masked against. The call is
/// rejected unless a self-mask seed is supplied for exactly the survivors and
/// an epoch-scoped pairwise seed for exactly every survivor/dropout edge. A
/// missing or surplus edge is an error, never a silently wrong aggregate.
pub fn unmask(
    epoch: Epoch,
    participants: &BTreeSet<NodeId>,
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
    let mut survivors = BTreeSet::new();
    for submission in submissions {
        if !survivors.insert(submission.node) {
            return Err(Error::DuplicateId);
        }
    }
    if !survivors.is_subset(participants)
        || survivor_self_seeds.keys().copied().collect::<BTreeSet<_>>() != survivors
    {
        return Err(Error::RosterMismatch);
    }
    let required_edges: BTreeSet<(NodeId, NodeId)> = survivors
        .iter()
        .flat_map(|survivor| {
            participants
                .difference(&survivors)
                .map(move |dropout| (*survivor, *dropout))
        })
        .collect();
    if dropout_pairwise.keys().copied().collect::<BTreeSet<_>>() != required_edges {
        return Err(Error::RosterMismatch);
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
        apply_stream(&mut sum, seed, epoch, false);
    }
    for (&(survivor, dropout), seed) in dropout_pairwise {
        // The survivor added the mask when dropout < survivor, else subtracted it.
        apply_stream(&mut sum, seed, epoch, dropout > survivor);
    }
    Ok(sum)
}

/// Survivor roster for one epoch. `participants` are the nodes that dealt
/// shares and that every survivor masked against; `survivors` are those
/// whose masked input is included in the sum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivorRoster {
    pub context: EpochContext,
    pub participants: BTreeSet<NodeId>,
    pub survivors: BTreeSet<NodeId>,
}

impl SurvivorRoster {
    pub const ENCODED_BYTES: usize = EPOCH_CONTEXT_BYTES + 16;

    pub fn dropouts(&self) -> BTreeSet<NodeId> {
        self.participants
            .difference(&self.survivors)
            .copied()
            .collect()
    }

    pub fn validate(&self) -> Result<()> {
        member_bitmap(&self.participants)?;
        if !self.survivors.is_subset(&self.participants) {
            return Err(Error::RosterMismatch);
        }
        if self.survivors.len() < usize::from(self.context.threshold) {
            return Err(Error::Threshold {
                got: self.survivors.len(),
                required: usize::from(self.context.threshold),
            });
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.context.encode().to_vec();
        out.extend_from_slice(&member_bitmap(&self.participants)?.to_le_bytes());
        out.extend_from_slice(&member_bitmap(&self.survivors)?.to_le_bytes());
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let context = EpochContext::read(&mut cursor)?;
        let participants = members_from_bitmap(cursor.u64()?);
        let survivors = members_from_bitmap(cursor.u64()?);
        cursor.finish()?;
        Ok(Self {
            context,
            participants,
            survivors,
        })
    }

    pub fn digest(&self) -> Result<Digest> {
        Ok(hash(&[b"EPICWSN-v1/survivor-roster", &self.encode()?]))
    }
}

/// Dealer commitments to the two shares held by one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharePairCommitment {
    pub self_mask: Digest,
    pub recovery: Digest,
}

/// One node's dealing for one epoch. Everything in it is safe to show to the
/// aggregator: the shares are sealed under pairwise keys, the commitments are
/// hashes of uniform values, and the hints are one-time-pad encryptions of the
/// epoch pairwise seeds under a pad derived from the recovery seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareDeal {
    pub dealer: NodeId,
    pub context: EpochContext,
    pub self_mask_commitment: Digest,
    pub recovery_commitment: Digest,
    /// One entry per roster member, the dealer included.
    pub share_commitments: BTreeMap<NodeId, SharePairCommitment>,
    /// One sealed share pair per roster member other than the dealer.
    pub sealed_shares: BTreeMap<NodeId, Vec<u8>>,
    /// One recovery hint per roster member other than the dealer.
    pub recovery_hints: BTreeMap<NodeId, Seed>,
}

/// The part of a deal that the aggregator forwards to one share holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareDelivery {
    pub dealer: NodeId,
    pub context: EpochContext,
    pub commitments: SharePairCommitment,
    pub sealed: Vec<u8>,
}

impl ShareDelivery {
    pub const ENCODED_BYTES: usize = 2 + EPOCH_CONTEXT_BYTES + 64 + SEALED_SHARE_BYTES;

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.sealed.len() != SEALED_SHARE_BYTES {
            return Err(Error::InvalidFrame);
        }
        let mut out = Vec::with_capacity(Self::ENCODED_BYTES);
        out.extend_from_slice(&self.dealer.to_le_bytes());
        out.extend_from_slice(&self.context.encode());
        out.extend_from_slice(&self.commitments.self_mask);
        out.extend_from_slice(&self.commitments.recovery);
        out.extend_from_slice(&self.sealed);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let delivery = Self {
            dealer: cursor.u16()?,
            context: EpochContext::read(&mut cursor)?,
            commitments: SharePairCommitment {
                self_mask: cursor.array()?,
                recovery: cursor.array()?,
            },
            sealed: cursor.take(SEALED_SHARE_BYTES)?.to_vec(),
        };
        cursor.finish()?;
        Ok(delivery)
    }
}

impl ShareDeal {
    /// Checks that the deal is addressed to exactly the roster `members`.
    pub fn validate(&self, members: &BTreeSet<NodeId>) -> Result<()> {
        let peers: BTreeSet<NodeId> = members
            .iter()
            .copied()
            .filter(|member| *member != self.dealer)
            .collect();
        if !members.contains(&self.dealer)
            || self
                .share_commitments
                .keys()
                .copied()
                .collect::<BTreeSet<_>>()
                != *members
            || self.sealed_shares.keys().copied().collect::<BTreeSet<_>>() != peers
            || self.recovery_hints.keys().copied().collect::<BTreeSet<_>>() != peers
            || self
                .sealed_shares
                .values()
                .any(|sealed| sealed.len() != SEALED_SHARE_BYTES)
        {
            return Err(Error::RosterMismatch);
        }
        validate_threshold(members.len(), usize::from(self.context.threshold))
    }

    /// Dealer commitments for one of the two shared secrets.
    pub fn commitments(&self, kind: SecretKind) -> Result<ShareCommitments> {
        let mut shares = BTreeMap::new();
        for (member, pair) in &self.share_commitments {
            let digest = match kind {
                SecretKind::SelfMask => pair.self_mask,
                SecretKind::Recovery => pair.recovery,
            };
            shares.insert(share_x(*member)?, digest);
        }
        Ok(ShareCommitments {
            secret: match kind {
                SecretKind::SelfMask => self.self_mask_commitment,
                SecretKind::Recovery => self.recovery_commitment,
            },
            shares,
        })
    }

    pub fn delivery_for(&self, holder: NodeId) -> Result<ShareDelivery> {
        Ok(ShareDelivery {
            dealer: self.dealer,
            context: self.context,
            commitments: *self
                .share_commitments
                .get(&holder)
                .ok_or(Error::RosterMismatch)?,
            sealed: self
                .sealed_shares
                .get(&holder)
                .ok_or(Error::RosterMismatch)?
                .clone(),
        })
    }

    /// Checks a released share against this dealer's commitment for the
    /// share's abscissa. A deal that names a member outside `1..=64` is
    /// refused, as [`Self::commitments`] refuses it.
    pub fn verify_released(&self, kind: SecretKind, share: &Share) -> Result<()> {
        if let (Some((first, _)), Some((last, _))) = (
            self.share_commitments.first_key_value(),
            self.share_commitments.last_key_value(),
        ) {
            share_x(*first)?;
            share_x(*last)?;
        }
        let pair = self
            .share_commitments
            .get(&NodeId::from(share.x))
            .ok_or(Error::InvalidShare)?;
        let expected = match kind {
            SecretKind::SelfMask => &pair.self_mask,
            SecretKind::Recovery => &pair.recovery,
        };
        let context = share_context(kind, &self.context, self.dealer);
        if share_commitment(&context, share)? == *expected {
            Ok(())
        } else {
            Err(Error::InvalidShare)
        }
    }

    /// Reconstruction of one of this dealer's secrets from shares that the
    /// caller has checked with [`Self::verify_released`], with coefficients
    /// computed once for all dealers whose shares come from the same
    /// holders. See [`ReconstructionPlan::reconstruct`] for what it checks.
    pub fn reconstruct_with(
        &self,
        kind: SecretKind,
        plan: &ReconstructionPlan,
        shares: &[Share],
    ) -> Result<Seed> {
        plan.reconstruct(
            &share_context(kind, &self.context, self.dealer),
            shares,
            match kind {
                SecretKind::SelfMask => &self.self_mask_commitment,
                SecretKind::Recovery => &self.recovery_commitment,
            },
        )
    }

    /// Verified reconstruction of one of this dealer's secrets.
    pub fn reconstruct(&self, kind: SecretKind, shares: &[Share]) -> Result<Seed> {
        reconstruct_verified(
            &share_context(kind, &self.context, self.dealer),
            shares,
            self.context.threshold,
            &self.commitments(kind)?,
        )
    }

    /// Epoch-scoped pairwise seed between this (dropped) dealer and `peer`,
    /// recovered from the reconstructed recovery seed and the public hint.
    pub fn recovered_pair_seed(&self, recovery_seed: &Seed, peer: NodeId) -> Result<Seed> {
        let hint = self
            .recovery_hints
            .get(&peer)
            .ok_or(Error::RosterMismatch)?;
        let mut pad = recovery_pad(recovery_seed, &self.context, self.dealer, peer);
        let seed = xor_seed(hint, &pad);
        pad.zeroize();
        Ok(seed)
    }

    pub fn encoded_len(members: usize) -> usize {
        2 + EPOCH_CONTEXT_BYTES
            + 1
            + 64
            + members * (2 + 64)
            + members.saturating_sub(1) * (2 + SEALED_SHARE_BYTES + 32)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let members =
            u8::try_from(self.share_commitments.len()).map_err(|_| Error::InvalidFrame)?;
        let mut out = Vec::with_capacity(Self::encoded_len(usize::from(members)));
        out.extend_from_slice(&self.dealer.to_le_bytes());
        out.extend_from_slice(&self.context.encode());
        out.push(members);
        out.extend_from_slice(&self.self_mask_commitment);
        out.extend_from_slice(&self.recovery_commitment);
        for (member, pair) in &self.share_commitments {
            out.extend_from_slice(&member.to_le_bytes());
            out.extend_from_slice(&pair.self_mask);
            out.extend_from_slice(&pair.recovery);
        }
        if self.sealed_shares.len() + 1 != usize::from(members)
            || self.recovery_hints.len() != self.sealed_shares.len()
        {
            return Err(Error::InvalidFrame);
        }
        for (holder, sealed) in &self.sealed_shares {
            let hint = self.recovery_hints.get(holder).ok_or(Error::InvalidFrame)?;
            if sealed.len() != SEALED_SHARE_BYTES {
                return Err(Error::InvalidFrame);
            }
            out.extend_from_slice(&holder.to_le_bytes());
            out.extend_from_slice(sealed);
            out.extend_from_slice(hint);
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let dealer = cursor.u16()?;
        let context = EpochContext::read(&mut cursor)?;
        let members = usize::from(cursor.u8()?);
        if !(2..=usize::from(MAX_MEMBER_ID)).contains(&members) {
            return Err(Error::InvalidFrame);
        }
        let self_mask_commitment = cursor.array()?;
        let recovery_commitment = cursor.array()?;
        let mut share_commitments = BTreeMap::new();
        for _ in 0..members {
            let member = cursor.u16()?;
            let pair = SharePairCommitment {
                self_mask: cursor.array()?,
                recovery: cursor.array()?,
            };
            if share_commitments.insert(member, pair).is_some() {
                return Err(Error::InvalidFrame);
            }
        }
        let mut sealed_shares = BTreeMap::new();
        let mut recovery_hints = BTreeMap::new();
        for _ in 0..members - 1 {
            let holder = cursor.u16()?;
            let sealed = cursor.take(SEALED_SHARE_BYTES)?.to_vec();
            let hint = cursor.array()?;
            if sealed_shares.insert(holder, sealed).is_some() {
                return Err(Error::InvalidFrame);
            }
            recovery_hints.insert(holder, hint);
        }
        cursor.finish()?;
        Ok(Self {
            dealer,
            context,
            self_mask_commitment,
            recovery_commitment,
            share_commitments,
            sealed_shares,
            recovery_hints,
        })
    }
}

/// Pairwise-authenticated statement that `sender` accepted a roster. The
/// aggregator relays these tags but can neither verify nor forge them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterEcho {
    pub sender: NodeId,
    pub recipient: NodeId,
    pub tag: [u8; ECHO_TAG_BYTES],
}

impl RosterEcho {
    pub const ENCODED_BYTES: usize = 4 + ECHO_TAG_BYTES;

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut out = [0u8; Self::ENCODED_BYTES];
        out[..2].copy_from_slice(&self.sender.to_le_bytes());
        out[2..4].copy_from_slice(&self.recipient.to_le_bytes());
        out[4..].copy_from_slice(&self.tag);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let echo = Self {
            sender: cursor.u16()?,
            recipient: cursor.u16()?,
            tag: cursor.array()?,
        };
        cursor.finish()?;
        Ok(echo)
    }
}

/// Shares a survivor releases for one accepted roster: a self-mask share for
/// every survivor and a recovery share for every dropout. By construction it
/// never contains both kinds for the same dealer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmaskRelease {
    pub holder: NodeId,
    pub context: EpochContext,
    pub roster_digest: Digest,
    pub self_mask_shares: BTreeMap<NodeId, Share>,
    pub recovery_shares: BTreeMap<NodeId, Share>,
}

impl UnmaskRelease {
    pub fn encoded_len(shares: usize) -> usize {
        2 + EPOCH_CONTEXT_BYTES + 32 + 1 + shares * 35
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let count = self.self_mask_shares.len() + self.recovery_shares.len();
        let mut out = Vec::with_capacity(Self::encoded_len(count));
        out.extend_from_slice(&self.holder.to_le_bytes());
        out.extend_from_slice(&self.context.encode());
        out.extend_from_slice(&self.roster_digest);
        out.push(u8::try_from(count).map_err(|_| Error::InvalidFrame)?);
        for (kind, shares) in [
            (SecretKind::SelfMask, &self.self_mask_shares),
            (SecretKind::Recovery, &self.recovery_shares),
        ] {
            for (dealer, share) in shares {
                out.extend_from_slice(&dealer.to_le_bytes());
                out.push(kind as u8);
                out.extend_from_slice(&share.value);
            }
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let holder = cursor.u16()?;
        let x = share_x(holder).map_err(|_| Error::InvalidFrame)?;
        let context = EpochContext::read(&mut cursor)?;
        let roster_digest = cursor.array()?;
        let count = usize::from(cursor.u8()?);
        if count > usize::from(MAX_MEMBER_ID) {
            return Err(Error::InvalidFrame);
        }
        let mut self_mask_shares = BTreeMap::new();
        let mut recovery_shares = BTreeMap::new();
        for _ in 0..count {
            let dealer = cursor.u16()?;
            let kind = cursor.u8()?;
            let share = Share {
                x,
                value: cursor.array()?,
            };
            // A release that names one dealer twice, in either kind, is
            // malformed: it would carry both secrets of that dealer.
            if self_mask_shares.contains_key(&dealer) || recovery_shares.contains_key(&dealer) {
                return Err(Error::InvalidFrame);
            }
            match kind {
                1 => self_mask_shares.insert(dealer, share),
                2 => recovery_shares.insert(dealer, share),
                _ => return Err(Error::InvalidFrame),
            };
        }
        cursor.finish()?;
        Ok(Self {
            holder,
            context,
            roster_digest,
            self_mask_shares,
            recovery_shares,
        })
    }
}

struct HeldShares {
    self_mask: Share,
    recovery: Share,
}

struct Round {
    context: EpochContext,
    self_mask_seed: Seed,
    own: HeldShares,
    held: BTreeMap<NodeId, HeldShares>,
    participants: Option<BTreeSet<NodeId>>,
    echoed: Option<Digest>,
    released: bool,
}

impl Round {
    fn erase(&mut self) {
        self.self_mask_seed.zeroize();
        self.own.self_mask.zeroize();
        self.own.recovery.zeroize();
        self.held.clear();
    }
}

impl Drop for Round {
    fn drop(&mut self) {
        self.erase();
    }
}

/// Sensor-side state machine for the aggregation rounds of one mask-key
/// generation. It enforces the rules the privacy argument depends on:
///
/// * epochs strictly increase, and each epoch is dealt and masked once;
/// * a roster is echoed only if it lists the node as a survivor, has at
///   least `threshold` survivors, and names exactly the set the node masked
///   against; at most one roster is echoed per epoch;
/// * shares are released once, only for the echoed roster, and only after
///   `threshold` survivors (the node included) are known to have echoed it.
///
/// `last_epoch` must be restored from monotonic storage after a reset.
/// Re-running an epoch after losing it would reuse one-time masks.
pub struct SecAggNode {
    id: NodeId,
    threshold: u8,
    members: BTreeSet<NodeId>,
    roots: PairwiseRoots,
    last_epoch: Epoch,
    round: Option<Round>,
}

impl SecAggNode {
    pub fn new(roots: PairwiseRoots, threshold: usize) -> Result<Self> {
        Self::resume(roots, threshold, 0)
    }

    /// Restores a node whose highest dealt epoch was `last_epoch`.
    pub fn resume(roots: PairwiseRoots, threshold: usize, last_epoch: Epoch) -> Result<Self> {
        let id = roots.node();
        let mut members = roots.peers();
        members.insert(id);
        validate_threshold(members.len(), threshold)?;
        Ok(Self {
            id,
            threshold: threshold as u8,
            members,
            roots,
            last_epoch,
            round: None,
        })
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn members(&self) -> &BTreeSet<NodeId> {
        &self.members
    }

    pub fn generation(&self) -> u32 {
        self.roots.generation()
    }

    /// Highest epoch this node has dealt. Persist it in monotonic storage.
    pub fn last_epoch(&self) -> Epoch {
        self.last_epoch
    }

    /// Dealers whose share pair this node holds in the round in progress,
    /// the node itself included. A participant that is missing here either
    /// sent this node nothing or sent a pair that did not open or did not
    /// match its commitments.
    pub fn held_dealers(&self) -> BTreeSet<NodeId> {
        let mut held: BTreeSet<NodeId> = self
            .round
            .as_ref()
            .map(|round| round.held.keys().copied().collect())
            .unwrap_or_default();
        if self.round.is_some() {
            held.insert(self.id);
        }
        held
    }

    /// Epoch of the round in progress, if this node has dealt and has not
    /// aborted since.
    pub fn round_epoch(&self) -> Option<Epoch> {
        self.round.as_ref().map(|round| round.context.epoch)
    }

    /// The context this node uses for `epoch`.
    pub fn context(&self, epoch: Epoch) -> EpochContext {
        EpochContext {
            cluster: self.roots.cluster(),
            generation: self.roots.generation(),
            epoch,
            threshold: self.threshold,
        }
    }

    /// Round 1. Samples fresh epoch secrets and shares them with the roster.
    pub fn deal(&mut self, epoch: Epoch, rng: &mut impl Entropy) -> Result<ShareDeal> {
        if epoch <= self.last_epoch {
            return Err(Error::Replay);
        }
        // The epoch is consumed even if dealing fails below.
        self.last_epoch = epoch;
        self.round = None;
        let context = self.context(epoch);
        let xs: Vec<u8> = self
            .members
            .iter()
            .map(|member| share_x(*member))
            .collect::<Result<_>>()?;
        let mut self_mask_seed = [0u8; 32];
        let mut recovery_seed = [0u8; 32];
        let mut coefficients = vec![0u8; usize::from(self.threshold - 1) * 32];
        rng.fill(&mut self_mask_seed)?;
        rng.fill(&mut recovery_seed)?;
        rng.fill(&mut coefficients)?;
        let self_shares = split_at(&self_mask_seed, self.threshold, &xs, &coefficients)?;
        rng.fill(&mut coefficients)?;
        let recovery_shares = split_at(&recovery_seed, self.threshold, &xs, &coefficients)?;
        coefficients.zeroize();

        let self_commitments = commit(
            &share_context(SecretKind::SelfMask, &context, self.id),
            &self_mask_seed,
            &self_shares,
        )?;
        let recovery_commitments = commit(
            &share_context(SecretKind::Recovery, &context, self.id),
            &recovery_seed,
            &recovery_shares,
        )?;

        let mut share_commitments = BTreeMap::new();
        let mut sealed_shares = BTreeMap::new();
        let mut recovery_hints = BTreeMap::new();
        let mut own = None;
        for ((member, self_share), recovery_share) in
            self.members.iter().zip(self_shares).zip(recovery_shares)
        {
            share_commitments.insert(
                *member,
                SharePairCommitment {
                    self_mask: self_commitments.shares[&self_share.x],
                    recovery: recovery_commitments.shares[&recovery_share.x],
                },
            );
            if *member == self.id {
                own = Some(HeldShares {
                    self_mask: self_share,
                    recovery: recovery_share,
                });
                continue;
            }
            let root = self.roots.root(*member)?;
            let mut key = share_wrap_key(root, &context, self.id, *member);
            let mut plaintext = [0u8; SHARE_PAIR_BYTES];
            plaintext[..32].copy_from_slice(&self_share.value);
            plaintext[32..].copy_from_slice(&recovery_share.value);
            let sealed = seal(
                &key,
                &nonce(
                    context.cluster,
                    self.id,
                    SHARE_DIRECTION,
                    epoch,
                    u32::from(*member),
                ),
                &share_wrap_aad(&context, self.id, *member),
                &plaintext,
            );
            key.zeroize();
            plaintext.zeroize();
            sealed_shares.insert(*member, sealed?);

            let mut pair = pair_mask_seed(root, &context);
            let mut pad = recovery_pad(&recovery_seed, &context, self.id, *member);
            recovery_hints.insert(*member, xor_seed(&pair, &pad));
            pair.zeroize();
            pad.zeroize();
        }
        // The recovery seed is needed only to build the hints. The node keeps
        // its own share so the roster can reconstruct it if this node drops.
        recovery_seed.zeroize();
        self.round = Some(Round {
            context,
            self_mask_seed,
            own: own.ok_or(Error::InvalidState)?,
            held: BTreeMap::new(),
            participants: None,
            echoed: None,
            released: false,
        });
        Ok(ShareDeal {
            dealer: self.id,
            context,
            self_mask_commitment: self_commitments.secret,
            recovery_commitment: recovery_commitments.secret,
            share_commitments,
            sealed_shares,
            recovery_hints,
        })
    }

    /// Stores the share pair another dealer addressed to this node. The pair
    /// is rejected unless it decrypts under the pairwise key shared with the
    /// dealer and matches the dealer's published commitments.
    pub fn receive_share(&mut self, delivery: &ShareDelivery) -> Result<()> {
        let id = self.id;
        let x = share_x(id)?;
        let round = self.round.as_mut().ok_or(Error::InvalidState)?;
        if round.released || delivery.context != round.context {
            return Err(Error::InvalidState);
        }
        if delivery.dealer == id || !self.members.contains(&delivery.dealer) {
            return Err(Error::RosterMismatch);
        }
        if round.held.contains_key(&delivery.dealer) {
            return Err(Error::DuplicateId);
        }
        let root = self.roots.root(delivery.dealer)?;
        let mut key = share_wrap_key(root, &round.context, delivery.dealer, id);
        let opened = open(
            &key,
            &nonce(
                round.context.cluster,
                delivery.dealer,
                SHARE_DIRECTION,
                round.context.epoch,
                u32::from(id),
            ),
            &share_wrap_aad(&round.context, delivery.dealer, id),
            &delivery.sealed,
        );
        key.zeroize();
        let mut plaintext = opened?;
        if plaintext.len() != SHARE_PAIR_BYTES {
            plaintext.zeroize();
            return Err(Error::InvalidShare);
        }
        let mut self_mask = Share { x, value: [0; 32] };
        let mut recovery = Share { x, value: [0; 32] };
        self_mask.value.copy_from_slice(&plaintext[..32]);
        recovery.value.copy_from_slice(&plaintext[32..]);
        plaintext.zeroize();
        let self_context = share_context(SecretKind::SelfMask, &round.context, delivery.dealer);
        let recovery_context = share_context(SecretKind::Recovery, &round.context, delivery.dealer);
        if share_commitment(&self_context, &self_mask)? != delivery.commitments.self_mask
            || share_commitment(&recovery_context, &recovery)? != delivery.commitments.recovery
        {
            return Err(Error::InvalidShare);
        }
        round.held.insert(
            delivery.dealer,
            HeldShares {
                self_mask,
                recovery,
            },
        );
        Ok(())
    }

    /// Round 2. Masks one reading against the announced participant set.
    /// A second call in the same epoch is refused: the masks are one-time.
    pub fn mask(&mut self, participants: &BTreeSet<NodeId>, reading: &[u32]) -> Result<Submission> {
        let id = self.id;
        let threshold = usize::from(self.threshold);
        let round = self.round.as_mut().ok_or(Error::InvalidState)?;
        if round.participants.is_some() || round.released {
            return Err(Error::InvalidState);
        }
        if !participants.contains(&id) || !participants.is_subset(&self.members) {
            return Err(Error::RosterMismatch);
        }
        if participants.len() < threshold {
            return Err(Error::Threshold {
                got: participants.len(),
                required: threshold,
            });
        }
        let mut pair_seeds = BTreeMap::new();
        for peer in participants.iter().filter(|peer| **peer != id) {
            pair_seeds.insert(
                *peer,
                pair_mask_seed(self.roots.root(*peer)?, &round.context),
            );
        }
        let submission = mask_reading(
            id,
            round.context.epoch,
            reading,
            &round.self_mask_seed,
            &pair_seeds,
        );
        pair_seeds.values_mut().for_each(Seed::zeroize);
        round.participants = Some(participants.clone());
        Ok(submission)
    }

    fn check_roster(&self, roster: &SurvivorRoster) -> Result<Digest> {
        let round = self.round.as_ref().ok_or(Error::InvalidState)?;
        if round.released {
            return Err(Error::InvalidState);
        }
        if roster.context != round.context
            || round.participants.as_ref() != Some(&roster.participants)
            || !roster.survivors.contains(&self.id)
        {
            return Err(Error::RosterMismatch);
        }
        roster.validate()?;
        roster.digest()
    }

    /// Round 3. Echoes the survivor roster to every other survivor under the
    /// pairwise key shared with it.
    ///
    /// The roster must be for the current epoch, list this node as a
    /// survivor, have at least `threshold` survivors, and name exactly the
    /// participant set this node masked against. The node echoes at most
    /// one roster per epoch; a second, different roster is refused as
    /// equivocation.
    pub fn echo(&mut self, roster: &SurvivorRoster) -> Result<Vec<RosterEcho>> {
        let digest = self.check_roster(roster)?;
        let id = self.id;
        let round = self.round.as_mut().ok_or(Error::InvalidState)?;
        match round.echoed {
            Some(previous) if previous != digest => return Err(Error::Equivocation),
            _ => round.echoed = Some(digest),
        }
        let mut echoes = Vec::with_capacity(roster.survivors.len().saturating_sub(1));
        for peer in roster.survivors.iter().filter(|peer| **peer != id) {
            let mut key = echo_key(self.roots.root(*peer)?, &round.context, id, *peer);
            echoes.push(RosterEcho {
                sender: id,
                recipient: *peer,
                tag: echo_tag(&key, &digest),
            });
            key.zeroize();
        }
        Ok(echoes)
    }

    /// Round 4. Releases one share per participant for the echoed roster: a
    /// self-mask share for each survivor, a recovery share for each dropout.
    ///
    /// Requires valid echoes of the same roster from at least
    /// `threshold - 1` other survivors. This quorum is what forces every
    /// honest release in an epoch to refer to one roster. Invalid echoes are
    /// ignored, not counted. The epoch secrets held by this node are erased
    /// before the release is returned.
    pub fn release(
        &mut self,
        roster: &SurvivorRoster,
        echoes: &[RosterEcho],
    ) -> Result<UnmaskRelease> {
        let digest = self.check_roster(roster)?;
        let id = self.id;
        let threshold = usize::from(self.threshold);
        let context = {
            let round = self.round.as_ref().ok_or(Error::InvalidState)?;
            match round.echoed {
                Some(echoed) if echoed == digest => {}
                Some(_) => return Err(Error::Equivocation),
                None => return Err(Error::InvalidState),
            }
            round.context
        };
        let mut confirmed = BTreeSet::new();
        for echo in echoes {
            if echo.recipient != id
                || echo.sender == id
                || !roster.survivors.contains(&echo.sender)
                || confirmed.contains(&echo.sender)
            {
                continue;
            }
            let Ok(root) = self.roots.root(echo.sender) else {
                continue;
            };
            let mut key = echo_key(root, &context, echo.sender, id);
            if ct_eq(&echo_tag(&key, &digest), &echo.tag) {
                confirmed.insert(echo.sender);
            }
            key.zeroize();
        }
        if confirmed.len() + 1 < threshold {
            return Err(Error::Threshold {
                got: confirmed.len() + 1,
                required: threshold,
            });
        }
        let round = self.round.as_mut().ok_or(Error::InvalidState)?;
        let mut self_mask_shares = BTreeMap::new();
        let mut recovery_shares = BTreeMap::new();
        for participant in &roster.participants {
            let held = if *participant == id {
                Some(&round.own)
            } else {
                round.held.get(participant)
            };
            let Some(held) = held else {
                continue;
            };
            if roster.survivors.contains(participant) {
                self_mask_shares.insert(*participant, held.self_mask.clone());
            } else {
                recovery_shares.insert(*participant, held.recovery.clone());
            }
        }
        round.released = true;
        round.erase();
        Ok(UnmaskRelease {
            holder: id,
            context,
            roster_digest: digest,
            self_mask_shares,
            recovery_shares,
        })
    }

    /// Abandons the current epoch and erases its secrets.
    pub fn abort_round(&mut self) {
        self.round = None;
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::crypto::xof;

    /// Deterministic test entropy. Never use outside tests.
    pub struct TestEntropy {
        seed: [u8; 32],
        counter: u64,
    }

    impl TestEntropy {
        pub fn new(label: u8) -> Self {
            Self {
                seed: [label; 32],
                counter: 0,
            }
        }
    }

    impl Entropy for TestEntropy {
        fn fill(&mut self, output: &mut [u8]) -> Result<()> {
            xof(&[&self.seed, &self.counter.to_le_bytes()], output);
            self.counter += 1;
            Ok(())
        }
    }

    /// Test-only read access to one pairwise root.
    #[cfg(feature = "pqc")]
    pub fn root_of(roots: &PairwiseRoots, peer: NodeId) -> &Seed {
        roots.root(peer).unwrap()
    }

    /// Test-only read access to one pairwise root of a node.
    pub fn root_of_node(node: &SecAggNode, peer: NodeId) -> &Seed {
        node.roots.root(peer).unwrap()
    }

    /// Roots for a complete pairwise graph. Tests stand in for the ML-KEM
    /// establishment in `mask_keys`, which has its own tests.
    pub fn test_nodes(count: NodeId, threshold: usize, generation: u32) -> Vec<SecAggNode> {
        let root = |left: NodeId, right: NodeId| -> Seed {
            let (low, high) = if left < right {
                (left, right)
            } else {
                (right, left)
            };
            hash(&[
                b"test-root",
                &generation.to_le_bytes(),
                &low.to_le_bytes(),
                &high.to_le_bytes(),
            ])
        };
        (1..=count)
            .map(|id| {
                let roots = (1..=count)
                    .filter(|peer| *peer != id)
                    .map(|peer| (peer, root(id, peer)))
                    .collect();
                SecAggNode::new(
                    PairwiseRoots::new(1, generation, id, roots).unwrap(),
                    threshold,
                )
                .unwrap()
            })
            .collect()
    }

    /// Runs rounds 1 and 2 for `nodes`. Returns the deals and one submission
    /// per node, all masked against the full set.
    pub fn deal_and_mask(
        nodes: &mut [SecAggNode],
        epoch: Epoch,
        readings: &[Vec<u32>],
        rng: &mut TestEntropy,
    ) -> (BTreeMap<NodeId, ShareDeal>, Vec<Submission>) {
        let deals: BTreeMap<NodeId, ShareDeal> = nodes
            .iter_mut()
            .map(|node| (node.id(), node.deal(epoch, rng).unwrap()))
            .collect();
        let participants: BTreeSet<NodeId> = deals.keys().copied().collect();
        for node in nodes.iter_mut() {
            for (dealer, deal) in &deals {
                if *dealer != node.id() {
                    node.receive_share(&deal.delivery_for(node.id()).unwrap())
                        .unwrap();
                }
            }
        }
        let submissions = nodes
            .iter_mut()
            .zip(readings)
            .map(|(node, reading)| node.mask(&participants, reading).unwrap())
            .collect();
        (deals, submissions)
    }

    /// Runs rounds 3 and 4 for the roster's survivors among `nodes` and
    /// returns their releases.
    pub fn release_all(nodes: &mut [SecAggNode], roster: &SurvivorRoster) -> Vec<UnmaskRelease> {
        let mut echoes = Vec::new();
        for node in nodes.iter_mut() {
            if roster.survivors.contains(&node.id()) {
                echoes.extend(node.echo(roster).unwrap());
            }
        }
        nodes
            .iter_mut()
            .filter(|node| roster.survivors.contains(&node.id()))
            .map(|node| node.release(roster, &echoes).unwrap())
            .collect()
    }

    /// Survivor self-mask seeds and survivor/dropout pairwise seeds.
    pub type Recovered = (BTreeMap<NodeId, Seed>, BTreeMap<(NodeId, NodeId), Seed>);

    /// Aggregator-side recovery from verified releases, without the epoch
    /// state machine in `protocol`.
    pub fn recover(
        deals: &BTreeMap<NodeId, ShareDeal>,
        roster: &SurvivorRoster,
        releases: &[UnmaskRelease],
    ) -> Result<Recovered> {
        let mut self_seeds = BTreeMap::new();
        for survivor in &roster.survivors {
            let shares: Vec<Share> = releases
                .iter()
                .filter_map(|release| release.self_mask_shares.get(survivor).cloned())
                .collect();
            self_seeds.insert(
                *survivor,
                deals[survivor].reconstruct(SecretKind::SelfMask, &shares)?,
            );
        }
        let mut pair_seeds = BTreeMap::new();
        for dropout in roster.dropouts() {
            let shares: Vec<Share> = releases
                .iter()
                .filter_map(|release| release.recovery_shares.get(&dropout).cloned())
                .collect();
            let recovery = deals[&dropout].reconstruct(SecretKind::Recovery, &shares)?;
            for survivor in &roster.survivors {
                pair_seeds.insert(
                    (*survivor, dropout),
                    deals[&dropout].recovered_pair_seed(&recovery, *survivor)?,
                );
            }
        }
        Ok((self_seeds, pair_seeds))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    fn roster(
        nodes: &[SecAggNode],
        epoch: Epoch,
        participants: &[NodeId],
        survivors: &[NodeId],
    ) -> SurvivorRoster {
        SurvivorRoster {
            context: nodes[0].context(epoch),
            participants: participants.iter().copied().collect(),
            survivors: survivors.iter().copied().collect(),
        }
    }

    fn sum(readings: &[Vec<u32>], members: &[NodeId]) -> Vec<u32> {
        let dimensions = readings[0].len();
        (0..dimensions)
            .map(|d| {
                members
                    .iter()
                    .map(|id| readings[usize::from(*id) - 1][d])
                    .sum()
            })
            .collect()
    }

    fn readings(count: u32) -> Vec<Vec<u32>> {
        (1..=count).map(|i| vec![i * 10, i * 10 + 1]).collect()
    }

    #[test]
    fn masks_cancel_without_dropout() {
        let mut nodes = test_nodes(3, 2, 1);
        let readings = readings(3);
        let mut rng = TestEntropy::new(1);
        let (deals, submissions) = deal_and_mask(&mut nodes, 7, &readings, &mut rng);
        let roster = roster(&nodes, 7, &[1, 2, 3], &[1, 2, 3]);
        let releases = release_all(&mut nodes, &roster);
        let (self_seeds, pair_seeds) = recover(&deals, &roster, &releases).unwrap();
        assert!(pair_seeds.is_empty());
        assert_eq!(
            unmask(
                7,
                &roster.participants,
                &submissions,
                2,
                &self_seeds,
                &pair_seeds
            )
            .unwrap(),
            sum(&readings, &[1, 2, 3])
        );
    }

    #[test]
    fn masked_vectors_do_not_equal_readings() {
        let mut nodes = test_nodes(3, 2, 1);
        let readings = readings(3);
        let mut rng = TestEntropy::new(2);
        let (_, submissions) = deal_and_mask(&mut nodes, 1, &readings, &mut rng);
        for (submission, reading) in submissions.iter().zip(&readings) {
            assert_ne!(&submission.masked, reading);
        }
    }

    #[test]
    fn dropouts_are_recovered_from_verified_shares() {
        let mut nodes = test_nodes(5, 3, 1);
        let readings = readings(5);
        let mut rng = TestEntropy::new(3);
        let (deals, submissions) = deal_and_mask(&mut nodes, 42, &readings, &mut rng);
        // Nodes 4 and 5 dealt and masked, but their submissions were lost.
        let roster = roster(&nodes, 42, &[1, 2, 3, 4, 5], &[1, 2, 3]);
        let releases = release_all(&mut nodes, &roster);
        let (self_seeds, pair_seeds) = recover(&deals, &roster, &releases).unwrap();
        assert_eq!(pair_seeds.len(), 6);
        assert_eq!(
            unmask(
                42,
                &roster.participants,
                &submissions[..3],
                2,
                &self_seeds,
                &pair_seeds
            )
            .unwrap(),
            sum(&readings, &[1, 2, 3])
        );
    }

    #[test]
    fn missing_edge_fails_closed() {
        let mut nodes = test_nodes(5, 3, 1);
        let readings = readings(5);
        let mut rng = TestEntropy::new(4);
        let (deals, submissions) = deal_and_mask(&mut nodes, 9, &readings, &mut rng);
        let roster = roster(&nodes, 9, &[1, 2, 3, 4, 5], &[1, 2, 3, 4]);
        let releases = release_all(&mut nodes, &roster);
        let (self_seeds, mut pair_seeds) = recover(&deals, &roster, &releases).unwrap();
        // All four survivor/dropout edges are required.
        assert_eq!(pair_seeds.len(), 4);
        pair_seeds.remove(&(2, 5));
        assert_eq!(
            unmask(
                9,
                &roster.participants,
                &submissions[..4],
                2,
                &self_seeds,
                &pair_seeds
            ),
            Err(Error::RosterMismatch)
        );
        // Omitting every edge, as if no node had dropped, is also rejected.
        assert_eq!(
            unmask(
                9,
                &roster.participants,
                &submissions[..4],
                2,
                &self_seeds,
                &BTreeMap::new()
            ),
            Err(Error::RosterMismatch)
        );
        // So is a missing survivor self-mask seed.
        let mut short = self_seeds.clone();
        short.remove(&1);
        assert_eq!(
            unmask(
                9,
                &roster.participants,
                &submissions[..4],
                2,
                &short,
                &BTreeMap::new()
            ),
            Err(Error::RosterMismatch)
        );
    }

    #[test]
    fn tampered_submission_is_rejected_by_integrity_check() {
        let mut nodes = test_nodes(3, 2, 1);
        let readings = readings(3);
        let mut rng = TestEntropy::new(5);
        let (deals, mut submissions) = deal_and_mask(&mut nodes, 7, &readings, &mut rng);
        let roster = roster(&nodes, 7, &[1, 2, 3], &[1, 2, 3]);
        let releases = release_all(&mut nodes, &roster);
        let (self_seeds, pair_seeds) = recover(&deals, &roster, &releases).unwrap();
        submissions[1].masked[0] = submissions[1].masked[0].wrapping_add(1_000_000);
        assert_eq!(
            unmask(
                7,
                &roster.participants,
                &submissions,
                2,
                &self_seeds,
                &pair_seeds
            ),
            Err(Error::Integrity)
        );
    }

    #[test]
    fn a_released_share_at_an_abscissa_without_a_commitment_is_rejected() {
        let mut nodes = test_nodes(3, 2, 1);
        let readings = readings(3);
        let mut rng = TestEntropy::new(9);
        let (deals, _) = deal_and_mask(&mut nodes, 3, &readings, &mut rng);
        let roster = roster(&nodes, 3, &[1, 2, 3], &[1, 2, 3]);
        let releases = release_all(&mut nodes, &roster);
        let genuine = releases[1].self_mask_shares[&1].clone();
        deals[&1]
            .verify_released(SecretKind::SelfMask, &genuine)
            .unwrap();
        for x in [0u8, 4, 65, 255] {
            let mut moved = genuine.clone();
            moved.x = x;
            assert_eq!(
                deals[&1].verify_released(SecretKind::SelfMask, &moved),
                Err(Error::InvalidShare),
                "abscissa {x}"
            );
        }
        // A deal that names a member outside 1..=64 was never validated and
        // is refused for every share, a genuine one included.
        for member in [0u16, 65, 300] {
            let mut deal = deals[&1].clone();
            let pair = deal.share_commitments[&2];
            deal.share_commitments.insert(member, pair);
            assert!(matches!(
                deal.verify_released(SecretKind::SelfMask, &genuine),
                Err(Error::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn forged_released_share_is_rejected() {
        let mut nodes = test_nodes(5, 3, 1);
        let readings = readings(5);
        let mut rng = TestEntropy::new(6);
        let (deals, _) = deal_and_mask(&mut nodes, 3, &readings, &mut rng);
        let roster = roster(&nodes, 3, &[1, 2, 3, 4, 5], &[1, 2, 3, 4]);
        let mut releases = release_all(&mut nodes, &roster);
        // Node 2 lies about its share of node 1's self-mask seed and about
        // its share of the dropout's recovery seed.
        releases[1].self_mask_shares.get_mut(&1).unwrap().value[0] ^= 1;
        releases[1].recovery_shares.get_mut(&5).unwrap().value[31] ^= 0x80;
        assert_eq!(
            deals[&1].verify_released(SecretKind::SelfMask, &releases[1].self_mask_shares[&1]),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            deals[&5].verify_released(SecretKind::Recovery, &releases[1].recovery_shares[&5]),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            recover(&deals, &roster, &releases).unwrap_err(),
            Error::InvalidShare
        );
        // Dropping the liar leaves three honest holders, which is enough.
        releases.remove(1);
        recover(&deals, &roster, &releases).unwrap();
    }

    #[test]
    fn share_of_one_kind_cannot_pass_as_the_other() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(7);
        let (deals, _) = deal_and_mask(&mut nodes, 3, &readings(3), &mut rng);
        let roster = roster(&nodes, 3, &[1, 2, 3], &[1, 2, 3]);
        let releases = release_all(&mut nodes, &roster);
        let share = &releases[1].self_mask_shares[&1];
        deals[&1]
            .verify_released(SecretKind::SelfMask, share)
            .unwrap();
        assert_eq!(
            deals[&1].verify_released(SecretKind::Recovery, share),
            Err(Error::InvalidShare)
        );
        assert_eq!(
            deals[&3].verify_released(SecretKind::SelfMask, share),
            Err(Error::InvalidShare)
        );
    }

    #[test]
    fn returning_dropout_is_not_exposed_by_earlier_recovery() {
        let mut nodes = test_nodes(4, 3, 1);
        let readings = readings(4);
        let mut rng = TestEntropy::new(8);

        // Epoch 1: node 4 drops after dealing. The aggregator legitimately
        // recovers node 4's epoch-1 pairwise seeds.
        let (deals_1, submissions_1) = deal_and_mask(&mut nodes, 1, &readings, &mut rng);
        let roster_1 = roster(&nodes, 1, &[1, 2, 3, 4], &[1, 2, 3]);
        let releases_1 = release_all(&mut nodes[..3], &roster_1);
        let (self_1, pairs_1) = recover(&deals_1, &roster_1, &releases_1).unwrap();
        assert_eq!(
            unmask(
                1,
                &roster_1.participants,
                &submissions_1[..3],
                2,
                &self_1,
                &pairs_1
            )
            .unwrap(),
            sum(&readings, &[1, 2, 3])
        );

        // Epoch 2: node 4 returns and survives. The aggregator learns node
        // 4's epoch-2 self-mask seed, as it does for every survivor.
        let (deals_2, submissions_2) = deal_and_mask(&mut nodes, 2, &readings, &mut rng);
        let roster_2 = roster(&nodes, 2, &[1, 2, 3, 4], &[1, 2, 3, 4]);
        let releases_2 = release_all(&mut nodes, &roster_2);
        let (self_2, pairs_2) = recover(&deals_2, &roster_2, &releases_2).unwrap();
        assert!(pairs_2.is_empty());
        assert_eq!(
            unmask(
                2,
                &roster_2.participants,
                &submissions_2,
                2,
                &self_2,
                &pairs_2
            )
            .unwrap(),
            sum(&readings, &[1, 2, 3, 4])
        );

        // The aggregator now tries to strip node 4's epoch-2 submission with
        // everything it has: the epoch-2 self-mask seed and the pairwise
        // seeds it recovered in epoch 1. With seeds reused across epochs this
        // would return node 4's reading. With epoch-scoped seeds it does not.
        let stale_pairs: BTreeMap<NodeId, Seed> = pairs_1
            .iter()
            .map(|(&(survivor, _), seed)| (survivor, *seed))
            .collect();
        let masks_only = mask_reading(4, 2, &[0, 0], &self_2[&4], &stale_pairs);
        let guess: Vec<u32> = submissions_2[3]
            .masked
            .iter()
            .zip(&masks_only.masked)
            .map(|(masked, mask)| masked.wrapping_sub(*mask))
            .collect();
        assert_ne!(guess, readings[3]);

        // Control: the same attack with the true epoch-2 pairwise seeds, which
        // the aggregator never receives, does recover the reading. This shows
        // the test would detect a regression to epoch-independent seeds.
        let true_pairs: BTreeMap<NodeId, Seed> = (1..=3)
            .map(|peer| {
                (
                    peer,
                    pair_mask_seed(nodes[3].roots.root(peer).unwrap(), &roster_2.context),
                )
            })
            .collect();
        let masks_only = mask_reading(4, 2, &[0, 0], &self_2[&4], &true_pairs);
        let recovered: Vec<u32> = submissions_2[3]
            .masked
            .iter()
            .zip(&masks_only.masked)
            .map(|(masked, mask)| masked.wrapping_sub(*mask))
            .collect();
        assert_eq!(recovered, readings[3]);
        for (peer, stale) in &stale_pairs {
            assert_ne!(stale, &true_pairs[peer]);
        }
    }

    #[test]
    fn epoch_secrets_are_fresh_in_every_epoch() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(9);
        let (deals_1, _) = deal_and_mask(&mut nodes, 1, &readings(3), &mut rng);
        let (deals_2, _) = deal_and_mask(&mut nodes, 2, &readings(3), &mut rng);
        for id in 1..=3 {
            assert_ne!(
                deals_1[&id].self_mask_commitment,
                deals_2[&id].self_mask_commitment
            );
            assert_ne!(
                deals_1[&id].recovery_commitment,
                deals_2[&id].recovery_commitment
            );
            assert_ne!(deals_1[&id].recovery_hints, deals_2[&id].recovery_hints);
        }
    }

    #[test]
    fn replayed_epoch_and_second_mask_are_refused() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(10);
        let (_, _) = deal_and_mask(&mut nodes, 5, &readings(3), &mut rng);
        let participants: BTreeSet<NodeId> = [1, 2, 3].into();
        assert_eq!(
            nodes[0].mask(&participants, &[1, 2]).unwrap_err(),
            Error::InvalidState
        );
        assert_eq!(nodes[0].deal(5, &mut rng).unwrap_err(), Error::Replay);
        assert_eq!(nodes[0].deal(4, &mut rng).unwrap_err(), Error::Replay);
        assert_eq!(nodes[0].last_epoch(), 5);
        nodes[0].deal(6, &mut rng).unwrap();
    }

    #[test]
    fn mask_requires_a_threshold_sized_participant_set() {
        let mut nodes = test_nodes(4, 3, 1);
        let mut rng = TestEntropy::new(11);
        nodes[0].deal(1, &mut rng).unwrap();
        assert!(matches!(
            nodes[0].mask(&[1, 2].into(), &[1]),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        assert_eq!(
            nodes[0].mask(&[2, 3, 4].into(), &[1]).unwrap_err(),
            Error::RosterMismatch
        );
        assert_eq!(
            nodes[0].mask(&[1, 2, 3, 9].into(), &[1]).unwrap_err(),
            Error::RosterMismatch
        );
    }

    #[test]
    fn node_refuses_a_second_roster_for_one_epoch() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(12);
        deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
        let first = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
        let second = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4]);
        nodes[0].echo(&first).unwrap();
        assert_eq!(nodes[0].echo(&second).unwrap_err(), Error::Equivocation);
        // Re-echoing the same roster is idempotent.
        nodes[0].echo(&first).unwrap();
        // The node will not release for a roster it did not echo.
        assert_eq!(
            nodes[0].release(&second, &[]).unwrap_err(),
            Error::Equivocation
        );
        // Nor before it has echoed anything.
        assert_eq!(
            nodes[1].release(&first, &[]).unwrap_err(),
            Error::InvalidState
        );
    }

    #[test]
    fn roster_must_match_the_set_the_node_masked_against() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(13);
        deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
        // A roster whose participant set differs from the masked-against set.
        let shrunk = roster(&nodes, 1, &[1, 2, 3, 4], &[1, 2, 3, 4]);
        assert_eq!(nodes[0].echo(&shrunk).unwrap_err(), Error::RosterMismatch);
        // A roster that declares this node a dropout: dropouts neither echo
        // nor release.
        let excluded = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[2, 3, 4, 5]);
        assert_eq!(nodes[0].echo(&excluded).unwrap_err(), Error::RosterMismatch);
        assert_eq!(
            nodes[0].release(&excluded, &[]).unwrap_err(),
            Error::RosterMismatch
        );
        // A roster below threshold.
        let small = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2]);
        assert!(matches!(
            nodes[0].echo(&small),
            Err(Error::Threshold { .. })
        ));
        // A roster for another epoch.
        let stale = roster(&nodes, 2, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
        assert_eq!(nodes[0].echo(&stale).unwrap_err(), Error::RosterMismatch);
        // None of the refusals consumed the node's single echo.
        let valid = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
        nodes[0].echo(&valid).unwrap();
    }

    #[test]
    fn node_that_has_not_masked_does_not_echo() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(14);
        let valid = roster(&nodes, 1, &[1, 2, 3], &[1, 2, 3]);
        assert_eq!(nodes[0].echo(&valid).unwrap_err(), Error::InvalidState);
        nodes[0].deal(1, &mut rng).unwrap();
        assert_eq!(nodes[0].echo(&valid).unwrap_err(), Error::RosterMismatch);
    }

    #[test]
    fn release_requires_threshold_echoes_and_ignores_forgeries() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(14);
        deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
        let roster = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
        let mut echoes = Vec::new();
        for node in nodes.iter_mut() {
            echoes.extend(node.echo(&roster).unwrap());
        }
        let to_one: Vec<RosterEcho> = echoes
            .iter()
            .copied()
            .filter(|echo| echo.recipient == 1)
            .collect();
        // One genuine echo plus the node itself is below the threshold of 3.
        assert!(matches!(
            nodes[0].release(&roster, &to_one[..1]),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        // Forged tags, duplicates, echoes addressed elsewhere and echoes from
        // non-survivors do not count.
        let mut forged = to_one[1];
        forged.tag[0] ^= 1;
        let elsewhere = echoes
            .iter()
            .copied()
            .find(|echo| echo.recipient == 2)
            .unwrap();
        let noise = [to_one[0], to_one[0], forged, elsewhere];
        assert!(matches!(
            nodes[0].release(&roster, &noise),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        ));
        // Two genuine echoes reach the threshold.
        let release = nodes[0].release(&roster, &to_one[..2]).unwrap();
        assert_eq!(release.self_mask_shares.len(), 5);
        assert!(release.recovery_shares.is_empty());
        // A node releases once per epoch.
        assert_eq!(
            nodes[0].release(&roster, &to_one).unwrap_err(),
            Error::InvalidState
        );
    }

    #[test]
    fn echo_for_one_roster_does_not_count_for_another() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(22);
        deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
        let roster_a = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
        let roster_b = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4]);
        nodes[0].echo(&roster_a).unwrap();
        // Nodes 2, 3 and 4 echo roster B. Their tags are valid tags, but for
        // a roster node 1 did not echo, so they give node 1 no quorum for A.
        let mut echoes_b = Vec::new();
        for node in nodes.iter_mut().skip(1).take(3) {
            echoes_b.extend(node.echo(&roster_b).unwrap());
        }
        assert!(matches!(
            nodes[0].release(&roster_a, &echoes_b),
            Err(Error::Threshold {
                got: 1,
                required: 3
            })
        ));
    }

    #[test]
    fn release_never_contains_both_secrets_of_one_participant() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(15);
        deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
        let roster = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3]);
        for release in release_all(&mut nodes[..3], &roster) {
            let survivors: BTreeSet<NodeId> = release.self_mask_shares.keys().copied().collect();
            let dropouts: BTreeSet<NodeId> = release.recovery_shares.keys().copied().collect();
            assert_eq!(survivors, roster.survivors);
            assert_eq!(dropouts, roster.dropouts());
            assert!(survivors.is_disjoint(&dropouts));
        }
    }

    #[test]
    fn equivocating_aggregator_cannot_obtain_both_secrets() {
        // n = 5, t = 3. The aggregator holds node 5's masked input and wants
        // both its self-mask seed and its pairwise seeds. It shows roster A
        // (node 5 survives) to some nodes and roster B (node 5 dropped) to
        // the others. Every split leaves at most one roster with enough
        // echoes, so node 5 is never fully unmasked.
        for split in 0..=4usize {
            let mut nodes = test_nodes(5, 3, 1);
            let mut rng = TestEntropy::new(16);
            deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
            let roster_a = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
            let roster_b = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4]);
            // Nodes 1..=split see roster B. The rest, and node 5, see A.
            let mut echoes_a = Vec::new();
            let mut echoes_b = Vec::new();
            for (index, node) in nodes.iter_mut().enumerate() {
                if index < split {
                    echoes_b.extend(node.echo(&roster_b).unwrap());
                } else {
                    echoes_a.extend(node.echo(&roster_a).unwrap());
                }
            }
            let mut released_a = 0;
            let mut released_b = 0;
            let mut self_mask_shares_of_5 = 0;
            let mut recovery_shares_of_5 = 0;
            for (index, node) in nodes.iter_mut().enumerate() {
                let outcome = if index < split {
                    node.release(&roster_b, &echoes_b)
                } else {
                    node.release(&roster_a, &echoes_a)
                };
                if let Ok(release) = outcome {
                    released_a += usize::from(index >= split);
                    released_b += usize::from(index < split);
                    self_mask_shares_of_5 += usize::from(release.self_mask_shares.contains_key(&5));
                    recovery_shares_of_5 += usize::from(release.recovery_shares.contains_key(&5));
                }
            }
            // All honest releases in the epoch refer to one roster.
            assert!(released_a == 0 || released_b == 0, "split {split}");
            assert!(
                self_mask_shares_of_5 < 3 || recovery_shares_of_5 < 3,
                "split {split}: both secrets of node 5 reached the threshold"
            );
        }
    }

    fn deal_and_deliver(nodes: &mut [SecAggNode], rng: &mut TestEntropy) {
        let deals: BTreeMap<NodeId, ShareDeal> = nodes
            .iter_mut()
            .map(|node| (node.id(), node.deal(1, rng).unwrap()))
            .collect();
        for node in nodes.iter_mut() {
            for (dealer, deal) in &deals {
                if *dealer != node.id() {
                    node.receive_share(&deal.delivery_for(node.id()).unwrap())
                        .unwrap();
                }
            }
        }
    }

    /// The attack TLC found against a variant of this protocol without the
    /// echo quorum (`GarudaNetSecAgg_mutant_no_echo_quorum.cfg`). n = 5,
    /// t = 3, no colluding sensor. The aggregator gives the sensors three
    /// different participant views and three different rosters. No sensor
    /// sees both of its own secrets requested, yet the combined releases
    /// would reveal node 2's self-mask seed and the recovery seeds of nodes
    /// 1 and 4, which are the only peers node 2 masked against.
    #[test]
    fn mixed_roster_attack_is_stopped_by_the_echo_quorum() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(21);
        deal_and_deliver(&mut nodes, &mut rng);
        let views: [&[NodeId]; 5] = [
            &[1, 2, 3, 4],
            &[1, 2, 4],
            &[1, 2, 3, 4, 5],
            &[1, 2, 3, 4],
            &[1, 2, 3, 4, 5],
        ];
        for (node, view) in nodes.iter_mut().zip(views) {
            node.mask(&view.iter().copied().collect(), &[9, 9]).unwrap();
        }
        // (releasing node, participants, survivors) exactly as in the trace.
        let shown: [(usize, &[NodeId], &[NodeId]); 4] = [
            (0, &[1, 2, 3, 4], &[1, 2, 3]),
            (2, &[1, 2, 3, 4, 5], &[2, 3, 5]),
            (3, &[1, 2, 3, 4], &[2, 3, 4]),
            (4, &[1, 2, 3, 4, 5], &[2, 3, 5]),
        ];
        // Every sensor accepts the roster it is shown: each roster is
        // individually well formed from that sensor's point of view.
        let mut echoes = Vec::new();
        let mut rosters = Vec::new();
        for (index, participants, survivors) in shown {
            let roster = roster(&nodes, 1, participants, survivors);
            echoes.extend(nodes[index].echo(&roster).unwrap());
            rosters.push((index, roster));
        }
        // But no roster gathers three echoes, so nothing is released.
        for (index, roster) in &rosters {
            assert!(
                matches!(
                    nodes[*index].release(roster, &echoes),
                    Err(Error::Threshold {
                        got: 1 | 2,
                        required: 3
                    })
                ),
                "node {} released",
                index + 1
            );
        }
    }

    #[test]
    fn split_participant_views_cannot_isolate_a_node() {
        // n = 5, t = 3. The aggregator tells node 1 to mask against {1, 2, 3}
        // only, and everyone else to mask against all five. It then
        // announces a roster in which nodes 2 and 3 dropped, hoping to
        // recover their pairwise seeds and node 1's self-mask seed together.
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(23);
        deal_and_deliver(&mut nodes, &mut rng);
        nodes[0].mask(&[1, 2, 3].into(), &[11, 12]).unwrap();
        for node in nodes.iter_mut().skip(1) {
            node.mask(&[1, 2, 3, 4, 5].into(), &[1, 2]).unwrap();
        }
        let attack = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 4, 5]);
        // Node 1 refuses: the roster does not name the set it masked
        // against. Nodes 2 and 3 refuse: dropouts do not echo or release.
        for node in nodes.iter_mut().take(3) {
            assert_eq!(node.echo(&attack).unwrap_err(), Error::RosterMismatch);
        }
        // Nodes 4 and 5 echo, but two echoes are below the threshold.
        let mut echoes = nodes[3].echo(&attack).unwrap();
        echoes.extend(nodes[4].echo(&attack).unwrap());
        for node in nodes.iter_mut().skip(3) {
            assert!(matches!(
                node.release(&attack, &echoes),
                Err(Error::Threshold {
                    got: 2,
                    required: 3
                })
            ));
        }
    }

    #[test]
    fn share_delivery_is_bound_to_dealer_holder_and_commitments() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(17);
        let deals: Vec<ShareDeal> = nodes
            .iter_mut()
            .map(|node| node.deal(1, &mut rng).unwrap())
            .collect();
        // Ciphertext tampering.
        let mut tampered = deals[1].delivery_for(1).unwrap();
        tampered.sealed[0] ^= 1;
        assert_eq!(
            nodes[0].receive_share(&tampered).unwrap_err(),
            Error::Authentication
        );
        // A share addressed to node 3 cannot be delivered to node 1.
        let mut misrouted = deals[1].delivery_for(3).unwrap();
        assert_eq!(
            nodes[0].receive_share(&misrouted).unwrap_err(),
            Error::Authentication
        );
        // A share relabelled as coming from another dealer is rejected.
        misrouted = deals[1].delivery_for(1).unwrap();
        misrouted.dealer = 3;
        assert_eq!(
            nodes[0].receive_share(&misrouted).unwrap_err(),
            Error::Authentication
        );
        // A valid ciphertext with a substituted commitment is rejected.
        let mut wrong_commitment = deals[1].delivery_for(1).unwrap();
        wrong_commitment.commitments.recovery[0] ^= 1;
        assert_eq!(
            nodes[0].receive_share(&wrong_commitment).unwrap_err(),
            Error::InvalidShare
        );
        // The genuine delivery is accepted once.
        let genuine = deals[1].delivery_for(1).unwrap();
        nodes[0].receive_share(&genuine).unwrap();
        assert_eq!(
            nodes[0].receive_share(&genuine).unwrap_err(),
            Error::DuplicateId
        );
        // A delivery from a previous epoch is refused.
        nodes[0].deal(2, &mut rng).unwrap();
        assert_eq!(
            nodes[0]
                .receive_share(&deals[2].delivery_for(1).unwrap())
                .unwrap_err(),
            Error::InvalidState
        );
    }

    #[test]
    fn hints_reveal_pair_seeds_only_with_the_recovery_seed() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(18);
        let (deals, _) = deal_and_mask(&mut nodes, 1, &readings(3), &mut rng);
        let context = nodes[0].context(1);
        let true_seed = pair_mask_seed(nodes[0].roots.root(3).unwrap(), &context);
        // The hint alone is not the pair seed, and a wrong recovery seed
        // yields a wrong pair seed.
        assert_ne!(deals[&3].recovery_hints[&1], true_seed);
        assert_ne!(
            deals[&3].recovered_pair_seed(&[0; 32], 1).unwrap(),
            true_seed
        );
        // Both ends derive the same epoch pair seed from their own roots.
        assert_eq!(
            pair_mask_seed(nodes[2].roots.root(1).unwrap(), &context),
            true_seed
        );
    }

    #[test]
    fn wire_objects_round_trip_and_match_the_size_model() {
        let mut nodes = test_nodes(5, 3, 1);
        let mut rng = TestEntropy::new(19);
        let (deals, _) = deal_and_mask(&mut nodes, 1, &readings(5), &mut rng);
        let roster = roster(&nodes, 1, &[1, 2, 3, 4, 5], &[1, 2, 3, 4]);
        let wire = deals[&2].encode().unwrap();
        assert_eq!(wire.len(), ShareDeal::encoded_len(5));
        assert_eq!(ShareDeal::decode(&wire).unwrap(), deals[&2]);
        deals[&2].validate(nodes[0].members()).unwrap();

        let delivery = deals[&2].delivery_for(4).unwrap();
        let wire = delivery.encode().unwrap();
        assert_eq!(wire.len(), ShareDelivery::ENCODED_BYTES);
        assert_eq!(ShareDelivery::decode(&wire).unwrap(), delivery);

        let wire = roster.encode().unwrap();
        assert_eq!(wire.len(), SurvivorRoster::ENCODED_BYTES);
        assert_eq!(SurvivorRoster::decode(&wire).unwrap(), roster);

        let echoes = nodes[0].echo(&roster).unwrap();
        assert_eq!(RosterEcho::decode(&echoes[0].encode()).unwrap(), echoes[0]);
        assert_eq!(nodes[0].echo(&roster).unwrap(), echoes);

        let releases = release_all(&mut nodes[..4], &roster);
        let wire = releases[0].encode().unwrap();
        assert_eq!(wire.len(), UnmaskRelease::encoded_len(5));
        assert_eq!(UnmaskRelease::decode(&wire).unwrap(), releases[0]);

        // Truncated and trailing bytes are rejected.
        assert!(UnmaskRelease::decode(&wire[..wire.len() - 1]).is_err());
        let mut long = wire.clone();
        long.push(0);
        assert!(UnmaskRelease::decode(&long).is_err());
    }

    #[test]
    fn release_wire_format_cannot_carry_both_secrets_of_one_dealer() {
        let mut nodes = test_nodes(3, 2, 1);
        let mut rng = TestEntropy::new(20);
        deal_and_mask(&mut nodes, 1, &readings(3), &mut rng);
        let roster = roster(&nodes, 1, &[1, 2, 3], &[1, 2, 3]);
        let mut release = release_all(&mut nodes, &roster).remove(0);
        let share = release.self_mask_shares[&2].clone();
        release.recovery_shares.insert(2, share);
        assert_eq!(
            UnmaskRelease::decode(&release.encode().unwrap()),
            Err(Error::InvalidFrame)
        );
    }

    #[test]
    fn per_epoch_wire_cost_at_the_default_profile() {
        // n = 32, t = 22. Bytes per node per epoch, before link framing.
        assert_eq!(ShareDeal::encoded_len(32), 5_723);
        assert_eq!(31 * ShareDelivery::ENCODED_BYTES, 4_836);
        assert_eq!(31 * RosterEcho::ENCODED_BYTES, 620);
        assert_eq!(UnmaskRelease::encoded_len(32), 1_165);
        assert_eq!(SurvivorRoster::ENCODED_BYTES, 26);
    }

    #[test]
    fn threshold_and_collusion_bounds() {
        assert!(validate_threshold(32, 22).is_ok());
        assert!(validate_threshold(32, 16).is_err());
        assert!(validate_threshold(3, 1).is_err());
        assert!(validate_threshold(3, 4).is_err());
        assert_eq!(collusion_bound(32, 22), 11);
        assert_eq!(collusion_bound(32, 17), 1);
        assert_eq!(collusion_bound(5, 3), 0);
        assert_eq!(collusion_bound(2, 2), 1);
    }

    #[test]
    fn member_identifiers_are_bounded() {
        assert!(PairwiseRoots::new(1, 1, 65, BTreeMap::from([(1, [0; 32])])).is_err());
        assert!(PairwiseRoots::new(1, 1, 1, BTreeMap::from([(0, [0; 32])])).is_err());
        assert!(PairwiseRoots::new(1, 1, 1, BTreeMap::from([(1, [0; 32])])).is_err());
        assert_eq!(member_bitmap(&[1, 64].into()).unwrap(), 1 | (1 << 63));
        assert_eq!(members_from_bitmap(0b101), [1, 3].into());
    }
}
