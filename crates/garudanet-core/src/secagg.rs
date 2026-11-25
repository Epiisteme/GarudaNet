//! Allocation-free sensor side of the double-masked aggregation rounds.
//!
//! The host reference (`backend/src/aggregation.rs`, `SecAggNode`) keeps the
//! round state in heap collections. This module runs the same four rounds
//! over fixed arrays and caller-supplied byte buffers, so the state a sensor
//! needs is known at compile time:
//!
//! * [`SensorSecAgg`] is the state machine. It deals the two epoch secrets,
//!   stores the share pairs addressed to it, masks one reading, echoes one
//!   survivor roster and releases one share per participant;
//! * [`PairwiseRoots`] is the boundary behind which the long-lived pairwise
//!   roots stay. [`RootTable`] is a software implementation of it;
//! * [`VerifiedRoster`] can only be built by checking the gateway's
//!   signature, so the state machine never sees an unsigned roster.
//!
//! Wire formats, key-derivation labels, the order in which entropy is
//! consumed and the order of checks are those of the host.
//! `backend/tests/core_secagg.rs` runs this state machine against the host
//! aggregator and host sensors, and compares a deal byte for byte.

use ascon_aead::{
    AsconAead128,
    aead::{AeadInOut, KeyInit},
};
use ascon_hash::{AsconXof128, ExtendableOutput, Update, XofReader};
use zeroize::Zeroize;

use crate::{
    AEAD_KEY_BYTES, AEAD_TAG_BYTES, DIGEST_BYTES, Digest, Error, HealthTestedTrng, JoinSignatures,
    MAX_DIMENSIONS, MAX_MEMBERS, NONCE_BYTES, RawEntropy, Result, hash,
};

pub const SEED_BYTES: usize = 32;
pub const EPOCH_CONTEXT_BYTES: usize = 10;
/// A self-mask share followed by a recovery share.
pub const SHARE_PAIR_BYTES: usize = 2 * SEED_BYTES;
pub const SEALED_SHARE_BYTES: usize = SHARE_PAIR_BYTES + AEAD_TAG_BYTES;
/// Dealer, context, two share commitments, one sealed share pair.
pub const SHARE_DELIVERY_BYTES: usize =
    2 + EPOCH_CONTEXT_BYTES + 2 * DIGEST_BYTES + SEALED_SHARE_BYTES;
pub const ECHO_TAG_BYTES: usize = 16;
pub const ROSTER_ECHO_BYTES: usize = 4 + ECHO_TAG_BYTES;
/// Context, participant bitmap, survivor bitmap.
pub const ROSTER_BYTES: usize = EPOCH_CONTEXT_BYTES + 16;

const DEAL_FIXED_BYTES: usize = 2 + EPOCH_CONTEXT_BYTES + 1 + 2 * DIGEST_BYTES;
const DEAL_COMMITMENT_ENTRY_BYTES: usize = 2 + 2 * DIGEST_BYTES;
const DEAL_SHARE_ENTRY_BYTES: usize = 2 + SEALED_SHARE_BYTES + SEED_BYTES;
const RELEASE_FIXED_BYTES: usize = 2 + EPOCH_CONTEXT_BYTES + DIGEST_BYTES + 1;
const RELEASE_ENTRY_BYTES: usize = 2 + 1 + SEED_BYTES;

const SELF_MASK: u8 = 1;
const RECOVERY: u8 = 2;
const SHARE_DIRECTION: u8 = 2;

pub(crate) const KDF_LABEL: &[u8] = b"EPICWSN-v1/kdf";
pub(crate) const MAC_LABEL: &[u8] = b"EPICWSN-v1/mac";
const PAIR_MASK_LABEL: &[u8] = b"EPICWSN-v1/pair-mask";
const SHARE_WRAP_LABEL: &[u8] = b"share-wrap";
const SHARE_WRAP_AAD_LABEL: &[u8] = b"EPICWSN-v1/share-wrap";
const ROSTER_ECHO_LABEL: &[u8] = b"roster-echo";
const RECOVERY_PAD_LABEL: &[u8] = b"pair-recovery-pad";
const SHARE_COMMIT_LABEL: &[u8] = b"EPICWSN-v1/share-commit";
const SECRET_COMMIT_LABEL: &[u8] = b"EPICWSN-v1/secret-commit";
const ROSTER_LABEL: &[u8] = b"EPICWSN-v1/survivor-roster";
const MASK_STREAM_LABEL: &[u8] = b"pm";
const INPUT_COMMIT_LABEL: &[u8] = b"commit";

/// Encoded length of one sensor's share deal for a roster of `members`.
pub const fn share_deal_len(members: usize) -> usize {
    DEAL_FIXED_BYTES
        + members * DEAL_COMMITMENT_ENTRY_BYTES
        + members.saturating_sub(1) * DEAL_SHARE_ENTRY_BYTES
}

/// Encoded length of a release carrying `shares` shares.
pub const fn unmask_release_len(shares: usize) -> usize {
    RELEASE_FIXED_BYTES + shares * RELEASE_ENTRY_BYTES
}

/// Encoded length of a masked input of `dimensions` values.
pub const fn masked_input_len(dimensions: usize) -> usize {
    1 + 4 * dimensions + DIGEST_BYTES
}

/// Source of secret randomness for seeds and polynomial coefficients.
pub trait Entropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<()>;
}

impl<R: RawEntropy> Entropy for HealthTestedTrng<R> {
    fn fill(&mut self, output: &mut [u8]) -> Result<()> {
        HealthTestedTrng::fill(self, output)
    }
}

/// Boundary behind which the long-lived pairwise roots of one mask-key
/// generation stay. The only operation is a keyed derivation, so a root is
/// never returned. Everything derived from it here is scoped to one epoch.
pub trait PairwiseRoots {
    fn cluster(&self) -> u8;
    fn generation(&self) -> u32;
    /// Identifier of the sensor that owns the roots.
    fn node(&self) -> u16;
    /// Bitmap of the peers a root is held for; bit `id - 1` stands for `id`.
    fn peers(&self) -> u64;
    /// Ascon-XOF128 over the root shared with `peer` followed by `parts`.
    fn derive(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()>;
}

pub(crate) fn xof_keyed(secret: &[u8], parts: &[&[u8]], output: &mut [u8]) {
    let mut state = AsconXof128::default();
    state.update(secret);
    for part in parts {
        state.update(part);
    }
    state.finalize_xof().read(output);
}

pub(crate) fn bit(id: u16) -> u64 {
    1u64 << (id - 1)
}

pub(crate) fn valid_id(id: u16) -> bool {
    (1..=MAX_MEMBERS as u16).contains(&id)
}

pub(crate) fn contains(set: u64, id: u16) -> bool {
    valid_id(id) && set & bit(id) != 0
}

/// Member identifiers of a bitmap in ascending order.
pub(crate) fn ids(set: u64) -> impl Iterator<Item = u16> {
    (1..=MAX_MEMBERS as u16).filter(move |id| set & bit(*id) != 0)
}

/// Software [`PairwiseRoots`] for up to `M` member identifiers. A port with
/// a secure partition keeps the roots there and implements the trait over
/// its own storage; this table is the reference and the host-test stand-in.
pub struct RootTable<const M: usize> {
    cluster: u8,
    generation: u32,
    node: u16,
    present: u64,
    roots: [[u8; SEED_BYTES]; M],
}

impl<const M: usize> RootTable<M> {
    const CHECK: () = assert!(M >= 2 && M <= MAX_MEMBERS);

    pub fn new(cluster: u8, generation: u32, node: u16) -> Result<Self> {
        let () = Self::CHECK;
        if !valid_id(node) || usize::from(node) > M {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            cluster,
            generation,
            node,
            present: 0,
            roots: [[0; SEED_BYTES]; M],
        })
    }

    /// Stores the root shared with `peer`. Each peer is installed once.
    pub fn install(&mut self, peer: u16, root: &[u8; SEED_BYTES]) -> Result<()> {
        if !valid_id(peer) || usize::from(peer) > M || peer == self.node {
            return Err(Error::InvalidConfiguration);
        }
        if contains(self.present, peer) {
            return Err(Error::Duplicate);
        }
        self.roots[usize::from(peer) - 1] = *root;
        self.present |= bit(peer);
        Ok(())
    }
}

impl<const M: usize> PairwiseRoots for RootTable<M> {
    fn cluster(&self) -> u8 {
        self.cluster
    }

    fn generation(&self) -> u32 {
        self.generation
    }

    fn node(&self) -> u16 {
        self.node
    }

    fn peers(&self) -> u64 {
        self.present
    }

    fn derive(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
        if !contains(self.present, peer) {
            return Err(Error::Roster);
        }
        xof_keyed(&self.roots[usize::from(peer) - 1], parts, output);
        Ok(())
    }
}

impl<const M: usize> Drop for RootTable<M> {
    fn drop(&mut self) {
        self.roots.zeroize();
    }
}

/// Public parameters that scope every derived key, share and commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochContext {
    pub cluster: u8,
    pub generation: u32,
    pub epoch: u32,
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
        let bytes: &[u8; EPOCH_CONTEXT_BYTES] = input.try_into().map_err(|_| Error::Malformed)?;
        Ok(Self {
            cluster: bytes[0],
            generation: u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            epoch: u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]),
            threshold: bytes[9],
        })
    }
}

/// Shared threshold rule: `2 <= t <= n` and `2t > n`.
pub fn validate_threshold(members: usize, threshold: usize) -> Result<()> {
    if threshold < 2 || threshold > members || 2 * threshold <= members {
        return Err(Error::InvalidConfiguration);
    }
    Ok(())
}

fn share_context(kind: u8, context: &[u8; EPOCH_CONTEXT_BYTES], dealer: u16) -> [u8; 13] {
    let mut out = [0u8; 13];
    out[0] = kind;
    out[1..11].copy_from_slice(context);
    out[11..].copy_from_slice(&dealer.to_le_bytes());
    out
}

fn directional_context(
    context: &[u8; EPOCH_CONTEXT_BYTES],
    sender: u16,
    recipient: u16,
) -> [u8; 14] {
    let mut out = [0u8; 14];
    out[..10].copy_from_slice(context);
    out[10..12].copy_from_slice(&sender.to_le_bytes());
    out[12..].copy_from_slice(&recipient.to_le_bytes());
    out
}

fn share_commitment(context: &[u8; 13], x: u8, value: &[u8]) -> Digest {
    hash(&[
        SHARE_COMMIT_LABEL,
        &(context.len() as u16).to_le_bytes(),
        context,
        &[x],
        value,
    ])
}

fn secret_commitment(context: &[u8; 13], secret: &[u8; SEED_BYTES]) -> Digest {
    hash(&[
        SECRET_COMMIT_LABEL,
        &(context.len() as u16).to_le_bytes(),
        context,
        secret,
    ])
}

/// Constant-time equality for tags and commitments.
pub(crate) fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    core::hint::black_box(difference) == 0
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let high = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(high));
        b >>= 1;
    }
    product
}

/// Evaluates the sharing polynomial with constant term `secret` and the
/// given higher coefficients at `x`, over GF(2^8), byte by byte.
fn share_at(
    secret: &[u8; SEED_BYTES],
    coefficients: &[[u8; SEED_BYTES]],
    x: u8,
) -> [u8; SEED_BYTES] {
    let mut value = *secret;
    let mut power = x;
    for coefficient in coefficients {
        for (out, c) in value.iter_mut().zip(coefficient) {
            *out ^= gf_mul(*c, power);
        }
        power = gf_mul(power, x);
    }
    value
}

fn share_nonce(cluster: u8, dealer: u16, epoch: u32, holder: u16) -> [u8; NONCE_BYTES] {
    let mut out = [0u8; NONCE_BYTES];
    out[0] = cluster;
    out[1..3].copy_from_slice(&dealer.to_le_bytes());
    out[3] = SHARE_DIRECTION;
    out[4..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..12].copy_from_slice(&u32::from(holder).to_le_bytes());
    out
}

fn share_aad(directional: &[u8; 14]) -> [u8; 35] {
    let mut out = [0u8; 35];
    out[..21].copy_from_slice(SHARE_WRAP_AAD_LABEL);
    out[21..].copy_from_slice(directional);
    out
}

fn seal_in_place(
    key: &[u8; AEAD_KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; AEAD_TAG_BYTES]> {
    let cipher = AsconAead128::new_from_slice(key).map_err(|_| Error::Authentication)?;
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), aad, buffer.into())
        .map_err(|_| Error::Authentication)?;
    let mut out = [0u8; AEAD_TAG_BYTES];
    out.copy_from_slice(&tag);
    Ok(out)
}

fn open_in_place(
    key: &[u8; AEAD_KEY_BYTES],
    nonce: &[u8; NONCE_BYTES],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; AEAD_TAG_BYTES],
) -> Result<()> {
    let cipher = AsconAead128::new_from_slice(key).map_err(|_| Error::Authentication)?;
    cipher
        .decrypt_inout_detached(nonce.into(), aad, buffer.into(), tag.into())
        .map_err(|_| Error::Authentication)
}

/// Key under which `sender` seals a share pair for `recipient`.
fn share_wrap_key<R: PairwiseRoots>(
    roots: &mut R,
    peer: u16,
    directional: &[u8; 14],
) -> Result<[u8; AEAD_KEY_BYTES]> {
    let mut key = [0u8; AEAD_KEY_BYTES];
    roots.derive(
        peer,
        &[
            KDF_LABEL,
            &[SHARE_WRAP_LABEL.len() as u8],
            SHARE_WRAP_LABEL,
            directional,
        ],
        &mut key,
    )?;
    Ok(key)
}

/// Tag by which `sender` tells `recipient` that it accepted a roster.
fn echo_tag<R: PairwiseRoots>(
    roots: &mut R,
    peer: u16,
    directional: &[u8; 14],
    roster_digest: &Digest,
) -> Result<[u8; ECHO_TAG_BYTES]> {
    let mut key = [0u8; SEED_BYTES];
    roots.derive(
        peer,
        &[
            KDF_LABEL,
            &[ROSTER_ECHO_LABEL.len() as u8],
            ROSTER_ECHO_LABEL,
            directional,
        ],
        &mut key,
    )?;
    let full = hash(&[
        MAC_LABEL,
        &key,
        &[ROSTER_ECHO_LABEL.len() as u8],
        ROSTER_ECHO_LABEL,
        roster_digest,
    ]);
    key.zeroize();
    let mut tag = [0u8; ECHO_TAG_BYTES];
    tag.copy_from_slice(&full[..ECHO_TAG_BYTES]);
    Ok(tag)
}

/// Epoch-scoped pairwise mask seed. Revealing it for one epoch reveals
/// nothing about any other epoch.
fn pair_mask_seed<R: PairwiseRoots>(
    roots: &mut R,
    peer: u16,
    epoch: u32,
) -> Result<[u8; SEED_BYTES]> {
    let mut seed = [0u8; SEED_BYTES];
    roots.derive(peer, &[PAIR_MASK_LABEL, &epoch.to_le_bytes()], &mut seed)?;
    Ok(seed)
}

fn apply_stream(values: &mut [u32], seed: &[u8; SEED_BYTES], epoch: u32, add: bool) {
    let mut stream = [0u8; 4 * MAX_DIMENSIONS];
    let stream_bytes = &mut stream[..4 * values.len()];
    xof_keyed(
        seed,
        &[MASK_STREAM_LABEL, &epoch.to_le_bytes()],
        stream_bytes,
    );
    for (value, mask) in values.iter_mut().zip(stream_bytes.chunks_exact(4)) {
        let mask = u32::from_le_bytes([mask[0], mask[1], mask[2], mask[3]]);
        *value = if add {
            value.wrapping_add(mask)
        } else {
            value.wrapping_sub(mask)
        };
    }
    stream.zeroize();
}

/// A survivor roster whose gateway signature has been verified. The only
/// constructor is [`VerifiedRoster::verify`], so [`SensorSecAgg`] cannot be
/// handed an unsigned roster. The signature authenticates the roster
/// against outsiders; protection against the gateway itself is the echo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRoster {
    context: EpochContext,
    participants: u64,
    survivors: u64,
    digest: Digest,
}

impl VerifiedRoster {
    /// Parses a signed roster object, `roster ‖ len16 ‖ signature`, and
    /// verifies the signature under the gateway key accepted at the join.
    pub fn verify<S: JoinSignatures>(
        object: &[u8],
        gateway_key: &[u8],
        signatures: &mut S,
    ) -> Result<Self> {
        if object.len() < ROSTER_BYTES + 2 {
            return Err(Error::Malformed);
        }
        let (roster, rest) = object.split_at(ROSTER_BYTES);
        let signature_len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let signature = &rest[2..];
        if signature.len() != signature_len {
            return Err(Error::Malformed);
        }
        signatures
            .verify(gateway_key, &[ROSTER_LABEL, roster], signature)
            .map_err(|_| Error::Authentication)?;
        let word = |at: usize| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&roster[at..at + 8]);
            u64::from_le_bytes(bytes)
        };
        Ok(Self {
            context: EpochContext::decode(&roster[..EPOCH_CONTEXT_BYTES])?,
            participants: word(EPOCH_CONTEXT_BYTES),
            survivors: word(EPOCH_CONTEXT_BYTES + 8),
            digest: hash(&[ROSTER_LABEL, roster]),
        })
    }

    pub fn context(&self) -> &EpochContext {
        &self.context
    }

    /// Sensors that dealt shares and that every survivor masked against.
    pub fn participants(&self) -> u64 {
        self.participants
    }

    /// Sensors whose masked input is included in the sum.
    pub fn survivors(&self) -> u64 {
        self.survivors
    }

    pub fn digest(&self) -> &Digest {
        &self.digest
    }
}

struct Round<const M: usize> {
    active: bool,
    context: EpochContext,
    self_mask_seed: [u8; SEED_BYTES],
    /// Share pair per dealer, at index `dealer - 1`: a self-mask share then
    /// a recovery share. The node's own pair is stored like any other.
    held: [[u8; SHARE_PAIR_BYTES]; M],
    held_from: u64,
    participants: Option<u64>,
    echoed: Option<Digest>,
    released: bool,
}

impl<const M: usize> Round<M> {
    const fn empty() -> Self {
        Self {
            active: false,
            context: EpochContext {
                cluster: 0,
                generation: 0,
                epoch: 0,
                threshold: 0,
            },
            self_mask_seed: [0; SEED_BYTES],
            held: [[0; SHARE_PAIR_BYTES]; M],
            held_from: 0,
            participants: None,
            echoed: None,
            released: false,
        }
    }

    /// Erases the epoch secrets and keeps the flags that refuse reuse.
    fn erase(&mut self) {
        self.self_mask_seed.zeroize();
        self.held.zeroize();
        self.held_from = 0;
    }

    fn reset(&mut self) {
        self.erase();
        self.active = false;
        self.participants = None;
        self.echoed = None;
        self.released = false;
    }
}

/// Sensor-side state machine for the aggregation rounds of one mask-key
/// generation, for member identifiers up to `M`. It enforces the rules the
/// privacy argument depends on:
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
///
/// The structure holds every byte of round state: one share pair per member
/// and `M` rows of dealing scratch. Objects are read from and written to
/// caller buffers.
pub struct SensorSecAgg<const M: usize> {
    id: u16,
    cluster: u8,
    generation: u32,
    threshold: u8,
    members: u64,
    last_epoch: u32,
    round: Round<M>,
    /// Polynomial coefficients while dealing; zero at all other times.
    scratch: [[u8; SEED_BYTES]; M],
}

impl<const M: usize> SensorSecAgg<M> {
    const CHECK: () = assert!(M >= 2 && M <= MAX_MEMBERS);

    pub fn new<R: PairwiseRoots>(roots: &R, threshold: u8) -> Result<Self> {
        Self::resume(roots, threshold, 0)
    }

    /// Restores a node whose highest dealt epoch was `last_epoch`.
    pub fn resume<R: PairwiseRoots>(roots: &R, threshold: u8, last_epoch: u32) -> Result<Self> {
        let () = Self::CHECK;
        let id = roots.node();
        let peers = roots.peers();
        if !valid_id(id) || peers == 0 || peers & bit(id) != 0 {
            return Err(Error::InvalidConfiguration);
        }
        let members = peers | bit(id);
        if M < MAX_MEMBERS && members >> M != 0 {
            return Err(Error::Capacity);
        }
        validate_threshold(members.count_ones() as usize, usize::from(threshold))?;
        Ok(Self {
            id,
            cluster: roots.cluster(),
            generation: roots.generation(),
            threshold,
            members,
            last_epoch,
            round: Round::empty(),
            scratch: [[0; SEED_BYTES]; M],
        })
    }

    pub fn id(&self) -> u16 {
        self.id
    }

    /// Bitmap of the roster, this node included.
    pub fn members(&self) -> u64 {
        self.members
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Highest epoch this node has dealt. Persist it in monotonic storage.
    pub fn last_epoch(&self) -> u32 {
        self.last_epoch
    }

    /// Bitmap of the dealers whose share pair this node holds in the round
    /// in progress, the node itself included. A participant that is missing
    /// here either sent this node nothing or sent a pair that did not open
    /// or did not match its commitments.
    pub fn held_dealers(&self) -> u64 {
        if self.round.active {
            self.round.held_from
        } else {
            0
        }
    }

    /// Epoch of the round in progress, if this node has dealt and has
    /// neither aborted nor been reset since.
    pub fn round_epoch(&self) -> Option<u32> {
        self.round.active.then_some(self.round.context.epoch)
    }

    /// The context this node uses for `epoch`.
    pub fn context(&self, epoch: u32) -> EpochContext {
        EpochContext {
            cluster: self.cluster,
            generation: self.generation,
            epoch,
            threshold: self.threshold,
        }
    }

    /// Encoded length of this node's share deal.
    pub fn deal_len(&self) -> usize {
        share_deal_len(self.members.count_ones() as usize)
    }

    fn check_roots<R: PairwiseRoots>(&self, roots: &R) -> Result<()> {
        if roots.node() != self.id
            || roots.cluster() != self.cluster
            || roots.generation() != self.generation
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }

    /// Round 1. Samples fresh epoch secrets, shares them with the roster and
    /// writes the encoded deal into `output`. Returns its length.
    ///
    /// The epoch is consumed even if dealing fails after this call has
    /// started to draw entropy. On failure `output` is zeroed.
    pub fn deal<R: PairwiseRoots, E: Entropy>(
        &mut self,
        epoch: u32,
        roots: &mut R,
        rng: &mut E,
        output: &mut [u8],
    ) -> Result<usize> {
        self.check_roots(roots)?;
        if epoch <= self.last_epoch {
            return Err(Error::Replay);
        }
        let len = self.deal_len();
        let output = output.get_mut(..len).ok_or(Error::Capacity)?;
        self.last_epoch = epoch;
        self.round.reset();

        let context = self.context(epoch);
        let mut self_mask_seed = [0u8; SEED_BYTES];
        let mut recovery_seed = [0u8; SEED_BYTES];
        let dealt = self.deal_into(
            &context,
            roots,
            rng,
            &mut self_mask_seed,
            &mut recovery_seed,
            output,
        );
        // The recovery seed is needed only to build the hints. The node
        // keeps its own share so the roster can reconstruct it on a dropout.
        recovery_seed.zeroize();
        self.scratch.zeroize();
        match dealt {
            Ok(()) => {
                self.round.context = context;
                self.round.self_mask_seed = self_mask_seed;
                self.round.held_from = bit(self.id);
                self.round.active = true;
                self_mask_seed.zeroize();
                Ok(len)
            }
            Err(error) => {
                self_mask_seed.zeroize();
                output.zeroize();
                self.round.reset();
                Err(error)
            }
        }
    }

    fn deal_into<R: PairwiseRoots, E: Entropy>(
        &mut self,
        context: &EpochContext,
        roots: &mut R,
        rng: &mut E,
        self_mask_seed: &mut [u8; SEED_BYTES],
        recovery_seed: &mut [u8; SEED_BYTES],
        out: &mut [u8],
    ) -> Result<()> {
        let id = self.id;
        let own = usize::from(id) - 1;
        let members = self.members;
        let count = members.count_ones() as usize;
        let degree = usize::from(self.threshold) - 1;
        let encoded_context = context.encode();
        let self_context = share_context(SELF_MASK, &encoded_context, id);
        let recovery_context = share_context(RECOVERY, &encoded_context, id);
        let commitments_at = DEAL_FIXED_BYTES;
        let shares_at = commitments_at + count * DEAL_COMMITMENT_ENTRY_BYTES;

        out[..2].copy_from_slice(&id.to_le_bytes());
        out[2..12].copy_from_slice(&encoded_context);
        out[12] = count as u8;

        rng.fill(self_mask_seed)?;
        rng.fill(recovery_seed)?;

        // First polynomial: the self-mask seed. Each peer's share waits in
        // its slot of the output until the recovery share joins it.
        rng.fill(self.scratch[..degree].as_flattened_mut())?;
        let mut peer_index = 0;
        for (index, member) in ids(members).enumerate() {
            let x = member as u8;
            let mut share = share_at(self_mask_seed, &self.scratch[..degree], x);
            let entry = commitments_at + index * DEAL_COMMITMENT_ENTRY_BYTES;
            out[entry..entry + 2].copy_from_slice(&member.to_le_bytes());
            out[entry + 2..entry + 34].copy_from_slice(&share_commitment(&self_context, x, &share));
            if member == id {
                self.round.held[own][..SEED_BYTES].copy_from_slice(&share);
            } else {
                let slot = shares_at + peer_index * DEAL_SHARE_ENTRY_BYTES;
                out[slot..slot + 2].copy_from_slice(&member.to_le_bytes());
                out[slot + 2..slot + 34].copy_from_slice(&share);
                peer_index += 1;
            }
            share.zeroize();
        }
        out[13..45].copy_from_slice(&secret_commitment(&self_context, self_mask_seed));

        // Second polynomial: the recovery seed. With both shares in place
        // the pair is sealed where it lies.
        rng.fill(self.scratch[..degree].as_flattened_mut())?;
        let mut peer_index = 0;
        for (index, member) in ids(members).enumerate() {
            let x = member as u8;
            let mut share = share_at(recovery_seed, &self.scratch[..degree], x);
            let entry = commitments_at + index * DEAL_COMMITMENT_ENTRY_BYTES;
            out[entry + 34..entry + 66].copy_from_slice(&share_commitment(
                &recovery_context,
                x,
                &share,
            ));
            if member == id {
                self.round.held[own][SEED_BYTES..].copy_from_slice(&share);
                share.zeroize();
                continue;
            }
            let slot = shares_at + peer_index * DEAL_SHARE_ENTRY_BYTES;
            peer_index += 1;
            out[slot + 34..slot + 66].copy_from_slice(&share);
            share.zeroize();

            let directional = directional_context(&encoded_context, id, member);
            let mut key = share_wrap_key(roots, member, &directional)?;
            let (pair, tag) =
                out[slot + 2..slot + 2 + SEALED_SHARE_BYTES].split_at_mut(SHARE_PAIR_BYTES);
            let sealed = seal_in_place(
                &key,
                &share_nonce(context.cluster, id, context.epoch, member),
                &share_aad(&directional),
                pair,
            );
            key.zeroize();
            tag.copy_from_slice(&sealed?);

            // Hint: the epoch pairwise seed under a one-time pad that only
            // the reconstructed recovery seed can remove.
            let mut pair_seed = pair_mask_seed(roots, member, context.epoch)?;
            let mut pad = [0u8; SEED_BYTES];
            xof_keyed(
                recovery_seed,
                &[
                    KDF_LABEL,
                    &[RECOVERY_PAD_LABEL.len() as u8],
                    RECOVERY_PAD_LABEL,
                    &directional,
                ],
                &mut pad,
            );
            let hint = &mut out[slot + 82..slot + 114];
            for (byte, (seed, pad)) in hint.iter_mut().zip(pair_seed.iter().zip(&pad)) {
                *byte = seed ^ pad;
            }
            pair_seed.zeroize();
            pad.zeroize();
        }
        out[45..77].copy_from_slice(&secret_commitment(&recovery_context, recovery_seed));
        Ok(())
    }

    /// Stores the share pair another dealer addressed to this node.
    /// `delivery` is one encoded share delivery. The pair is rejected unless
    /// it opens under the pairwise key shared with the dealer and matches
    /// the dealer's published commitments.
    pub fn receive_share<R: PairwiseRoots>(
        &mut self,
        delivery: &[u8],
        roots: &mut R,
    ) -> Result<()> {
        self.check_roots(roots)?;
        if delivery.len() != SHARE_DELIVERY_BYTES {
            return Err(Error::Malformed);
        }
        let id = self.id;
        let dealer = u16::from_le_bytes([delivery[0], delivery[1]]);
        let context = EpochContext::decode(&delivery[2..12])?;
        let round = &mut self.round;
        if !round.active || round.released || context != round.context {
            return Err(Error::InvalidState);
        }
        if dealer == id || !contains(self.members, dealer) {
            return Err(Error::Roster);
        }
        if contains(round.held_from, dealer) {
            return Err(Error::Duplicate);
        }
        let encoded_context = context.encode();
        let directional = directional_context(&encoded_context, dealer, id);
        let mut pair = [0u8; SHARE_PAIR_BYTES];
        pair.copy_from_slice(&delivery[76..76 + SHARE_PAIR_BYTES]);
        let mut tag = [0u8; AEAD_TAG_BYTES];
        tag.copy_from_slice(&delivery[76 + SHARE_PAIR_BYTES..]);
        let mut key = share_wrap_key(roots, dealer, &directional)?;
        let opened = open_in_place(
            &key,
            &share_nonce(context.cluster, dealer, context.epoch, id),
            &share_aad(&directional),
            &mut pair,
            &tag,
        );
        key.zeroize();
        if let Err(error) = opened {
            pair.zeroize();
            return Err(error);
        }
        let x = id as u8;
        let self_context = share_context(SELF_MASK, &encoded_context, dealer);
        let recovery_context = share_context(RECOVERY, &encoded_context, dealer);
        let matches = ct_eq(
            &share_commitment(&self_context, x, &pair[..SEED_BYTES]),
            &delivery[12..44],
        ) & ct_eq(
            &share_commitment(&recovery_context, x, &pair[SEED_BYTES..]),
            &delivery[44..76],
        );
        if !matches {
            pair.zeroize();
            return Err(Error::InvalidShare);
        }
        round.held[usize::from(dealer) - 1] = pair;
        round.held_from |= bit(dealer);
        pair.zeroize();
        Ok(())
    }

    /// Round 2. Masks one reading against the announced participant set and
    /// writes the encoded masked input into `output`. Returns its length.
    /// A second call in the same epoch is refused: the masks are one-time.
    pub fn mask<R: PairwiseRoots>(
        &mut self,
        participants: u64,
        reading: &[u32],
        roots: &mut R,
        output: &mut [u8],
    ) -> Result<usize> {
        self.check_roots(roots)?;
        let id = self.id;
        let round = &mut self.round;
        if !round.active || round.participants.is_some() || round.released {
            return Err(Error::InvalidState);
        }
        if !contains(participants, id) || participants & !self.members != 0 {
            return Err(Error::Roster);
        }
        if (participants.count_ones() as usize) < usize::from(self.threshold) {
            return Err(Error::Threshold);
        }
        let dimensions = reading.len();
        if !(1..=MAX_DIMENSIONS).contains(&dimensions) {
            return Err(Error::InvalidConfiguration);
        }
        let len = masked_input_len(dimensions);
        let output = output.get_mut(..len).ok_or(Error::Capacity)?;
        let epoch = round.context.epoch;

        let mut values = [0u32; MAX_DIMENSIONS];
        let masked = &mut values[..dimensions];
        masked.copy_from_slice(reading);
        for peer in ids(participants & !bit(id)) {
            // The lower identifier of each pair subtracts, the higher adds.
            let mut seed = match pair_mask_seed(roots, peer, epoch) {
                Ok(seed) => seed,
                Err(error) => {
                    values.zeroize();
                    return Err(error);
                }
            };
            apply_stream(masked, &seed, epoch, peer < id);
            seed.zeroize();
        }
        apply_stream(masked, &round.self_mask_seed, epoch, true);

        output[0] = dimensions as u8;
        for (chunk, value) in output[1..1 + 4 * dimensions]
            .chunks_exact_mut(4)
            .zip(&*masked)
        {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        let commitment = hash(&[
            INPUT_COMMIT_LABEL,
            &epoch.to_le_bytes(),
            &id.to_le_bytes(),
            &output[1..1 + 4 * dimensions],
        ]);
        output[1 + 4 * dimensions..].copy_from_slice(&commitment);
        round.participants = Some(participants);
        Ok(len)
    }

    fn check_roster(&self, roster: &VerifiedRoster) -> Result<()> {
        let round = &self.round;
        if !round.active || round.released {
            return Err(Error::InvalidState);
        }
        if roster.context != round.context
            || round.participants != Some(roster.participants)
            || !contains(roster.survivors, self.id)
            || roster.survivors & !roster.participants != 0
        {
            return Err(Error::Roster);
        }
        if (roster.survivors.count_ones() as usize) < usize::from(self.threshold) {
            return Err(Error::Threshold);
        }
        Ok(())
    }

    /// Round 3. Echoes the survivor roster to every other survivor under the
    /// pairwise key shared with it, and writes the echoes into `output`.
    /// Returns their total length.
    ///
    /// The roster must be for the current epoch, list this node as a
    /// survivor, have at least `threshold` survivors, and name exactly the
    /// participant set this node masked against. The node echoes at most
    /// one roster per epoch; a second, different roster is refused as
    /// equivocation.
    pub fn echo<R: PairwiseRoots>(
        &mut self,
        roster: &VerifiedRoster,
        roots: &mut R,
        output: &mut [u8],
    ) -> Result<usize> {
        self.check_roots(roots)?;
        self.check_roster(roster)?;
        let id = self.id;
        let others = roster.survivors & !bit(id);
        let len = others.count_ones() as usize * ROSTER_ECHO_BYTES;
        let output = output.get_mut(..len).ok_or(Error::Capacity)?;
        match self.round.echoed {
            Some(previous) if previous != roster.digest => return Err(Error::Equivocation),
            _ => self.round.echoed = Some(roster.digest),
        }
        let encoded_context = self.round.context.encode();
        for (peer, echo) in ids(others).zip(output.chunks_exact_mut(ROSTER_ECHO_BYTES)) {
            let directional = directional_context(&encoded_context, id, peer);
            let tag = echo_tag(roots, peer, &directional, &roster.digest)?;
            echo[..2].copy_from_slice(&id.to_le_bytes());
            echo[2..4].copy_from_slice(&peer.to_le_bytes());
            echo[4..].copy_from_slice(&tag);
        }
        Ok(len)
    }

    /// Round 4. Releases one share per participant for the echoed roster: a
    /// self-mask share for each survivor, a recovery share for each dropout.
    /// Writes the encoded release into `output` and returns its length.
    ///
    /// `echoes` is a sequence of encoded roster echoes. The release requires
    /// valid echoes of the same roster from at least `threshold - 1` other
    /// survivors. This quorum is what forces every honest release in an
    /// epoch to refer to one roster. Invalid echoes are ignored, not
    /// counted. The epoch secrets held by this node are erased before the
    /// call returns.
    pub fn release<R: PairwiseRoots>(
        &mut self,
        roster: &VerifiedRoster,
        echoes: &[u8],
        roots: &mut R,
        output: &mut [u8],
    ) -> Result<usize> {
        self.check_roots(roots)?;
        self.check_roster(roster)?;
        match self.round.echoed {
            Some(echoed) if echoed == roster.digest => {}
            Some(_) => return Err(Error::Equivocation),
            None => return Err(Error::InvalidState),
        }
        if echoes.len() % ROSTER_ECHO_BYTES != 0 {
            return Err(Error::Malformed);
        }
        let id = self.id;
        let encoded_context = self.round.context.encode();
        let mut confirmed = 0u64;
        for echo in echoes.chunks_exact(ROSTER_ECHO_BYTES) {
            let sender = u16::from_le_bytes([echo[0], echo[1]]);
            let recipient = u16::from_le_bytes([echo[2], echo[3]]);
            if recipient != id
                || sender == id
                || !contains(roster.survivors, sender)
                || contains(confirmed, sender)
            {
                continue;
            }
            let directional = directional_context(&encoded_context, sender, id);
            let Ok(expected) = echo_tag(roots, sender, &directional, &roster.digest) else {
                continue;
            };
            if ct_eq(&expected, &echo[4..]) {
                confirmed |= bit(sender);
            }
        }
        if confirmed.count_ones() as usize + 1 < usize::from(self.threshold) {
            return Err(Error::Threshold);
        }

        let releasable = roster.participants & self.round.held_from;
        let len = unmask_release_len(releasable.count_ones() as usize);
        let output = output.get_mut(..len).ok_or(Error::Capacity)?;
        output[..2].copy_from_slice(&id.to_le_bytes());
        output[2..12].copy_from_slice(&encoded_context);
        output[12..44].copy_from_slice(&roster.digest);
        output[44] = releasable.count_ones() as u8;
        // Self-mask shares of survivors first, then recovery shares of
        // dropouts. No dealer appears in both groups.
        let groups = [
            (SELF_MASK, releasable & roster.survivors, 0),
            (RECOVERY, releasable & !roster.survivors, SEED_BYTES),
        ];
        let mut entries = output[RELEASE_FIXED_BYTES..].chunks_exact_mut(RELEASE_ENTRY_BYTES);
        for (kind, dealers, at) in groups {
            for dealer in ids(dealers) {
                let entry = entries.next().ok_or(Error::Capacity)?;
                entry[..2].copy_from_slice(&dealer.to_le_bytes());
                entry[2] = kind;
                entry[3..].copy_from_slice(
                    &self.round.held[usize::from(dealer) - 1][at..at + SEED_BYTES],
                );
            }
        }
        self.round.released = true;
        self.round.erase();
        Ok(len)
    }

    /// Abandons the current epoch and erases its secrets.
    pub fn abort_round(&mut self) {
        self.round.reset();
    }
}

impl<const M: usize> Drop for SensorSecAgg<M> {
    fn drop(&mut self) {
        self.round.erase();
        self.scratch.zeroize();
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Deterministic byte stream. Never use outside tests.
    pub struct StreamEntropy {
        seed: [u8; 32],
        counter: u64,
    }

    impl StreamEntropy {
        pub fn new(label: u8) -> Self {
            Self {
                seed: [label; 32],
                counter: 0,
            }
        }
    }

    impl Entropy for StreamEntropy {
        fn fill(&mut self, output: &mut [u8]) -> Result<()> {
            xof_keyed(&self.seed, &[&self.counter.to_le_bytes()], output);
            self.counter += 1;
            Ok(())
        }
    }

    /// Signature service that accepts exactly the signature `b"ok"`.
    pub struct MockSignatures;

    impl JoinSignatures for MockSignatures {
        fn verify(&mut self, _key: &[u8], _message: &[&[u8]], signature: &[u8]) -> Result<()> {
            if signature == b"ok" {
                Ok(())
            } else {
                Err(Error::Authentication)
            }
        }

        fn sign(&mut self, _message: &[&[u8]], _output: &mut [u8]) -> Result<usize> {
            Err(Error::InvalidState)
        }
    }

    pub fn test_root(generation: u32, left: u16, right: u16) -> [u8; 32] {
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
    }

    pub fn root_table<const M: usize>(count: u16, id: u16, generation: u32) -> RootTable<M> {
        let mut table = RootTable::new(1, generation, id).unwrap();
        for peer in (1..=count).filter(|peer| *peer != id) {
            table
                .install(peer, &test_root(generation, id, peer))
                .unwrap();
        }
        table
    }

    pub fn all(count: u16) -> u64 {
        (1u64 << count) - 1
    }

    /// Encodes a signed roster the mock signature service accepts.
    pub fn signed_roster(
        context: &EpochContext,
        participants: u64,
        survivors: u64,
    ) -> [u8; ROSTER_BYTES + 4] {
        let mut out = [0u8; ROSTER_BYTES + 4];
        out[..10].copy_from_slice(&context.encode());
        out[10..18].copy_from_slice(&participants.to_le_bytes());
        out[18..26].copy_from_slice(&survivors.to_le_bytes());
        out[26..28].copy_from_slice(&2u16.to_le_bytes());
        out[28..].copy_from_slice(b"ok");
        out
    }

    pub fn roster(context: &EpochContext, participants: u64, survivors: u64) -> VerifiedRoster {
        VerifiedRoster::verify(
            &signed_roster(context, participants, survivors),
            &[],
            &mut MockSignatures,
        )
        .unwrap()
    }
}

#[cfg(test)]
// The tests index parallel arrays of nodes, root tables and buffers.
#[allow(clippy::needless_range_loop)]
mod tests {
    use super::test_support::*;
    use super::*;

    const N: usize = 5;
    const T: u8 = 3;
    const DIMS: usize = 2;
    const DEAL: usize = share_deal_len(N);

    struct Cluster {
        roots: [RootTable<8>; N],
        nodes: [SensorSecAgg<8>; N],
        rng: StreamEntropy,
    }

    fn cluster() -> Cluster {
        let roots: [RootTable<8>; N] =
            core::array::from_fn(|i| root_table(N as u16, i as u16 + 1, 1));
        let nodes = core::array::from_fn(|i| SensorSecAgg::new(&roots[i], T).unwrap());
        Cluster {
            roots,
            nodes,
            rng: StreamEntropy::new(7),
        }
    }

    /// One 156-byte delivery cut out of an encoded deal, as the aggregator
    /// forwards it to `holder`.
    fn delivery(deal: &[u8], count: usize, holder: u16) -> [u8; SHARE_DELIVERY_BYTES] {
        let mut out = [0u8; SHARE_DELIVERY_BYTES];
        out[..12].copy_from_slice(&deal[..12]);
        let commitments = &deal[DEAL_FIXED_BYTES..];
        for entry in commitments
            .chunks_exact(DEAL_COMMITMENT_ENTRY_BYTES)
            .take(count)
        {
            if u16::from_le_bytes([entry[0], entry[1]]) == holder {
                out[12..76].copy_from_slice(&entry[2..]);
            }
        }
        let shares = &deal[DEAL_FIXED_BYTES + count * DEAL_COMMITMENT_ENTRY_BYTES..];
        for entry in shares.chunks_exact(DEAL_SHARE_ENTRY_BYTES) {
            if u16::from_le_bytes([entry[0], entry[1]]) == holder {
                out[76..].copy_from_slice(&entry[2..2 + SEALED_SHARE_BYTES]);
            }
        }
        out
    }

    fn deal_all(c: &mut Cluster, epoch: u32) -> [[u8; DEAL]; N] {
        let mut deals = [[0u8; DEAL]; N];
        for i in 0..N {
            let len = c.nodes[i]
                .deal(epoch, &mut c.roots[i], &mut c.rng, &mut deals[i])
                .unwrap();
            assert_eq!(len, DEAL);
        }
        for holder in 0..N {
            for (dealer, deal) in deals.iter().enumerate() {
                if dealer != holder {
                    c.nodes[holder]
                        .receive_share(&delivery(deal, N, holder as u16 + 1), &mut c.roots[holder])
                        .unwrap();
                }
            }
        }
        deals
    }

    fn mask_all(c: &mut Cluster, readings: &[[u32; DIMS]; N]) -> [[u32; DIMS]; N] {
        let mut masked = [[0u32; DIMS]; N];
        for i in 0..N {
            let mut out = [0u8; masked_input_len(DIMS)];
            let len = c.nodes[i]
                .mask(all(N as u16), &readings[i], &mut c.roots[i], &mut out)
                .unwrap();
            assert_eq!(len, out.len());
            assert_eq!(out[0], DIMS as u8);
            for (value, bytes) in masked[i].iter_mut().zip(out[1..].chunks_exact(4)) {
                *value = u32::from_le_bytes(bytes.try_into().unwrap());
            }
        }
        masked
    }

    fn echo_all(c: &mut Cluster, roster: &VerifiedRoster) -> ([u8; N * (N - 1) * 20], usize) {
        let mut echoes = [0u8; N * (N - 1) * 20];
        let mut at = 0;
        for i in 0..N {
            if contains(roster.survivors(), i as u16 + 1) {
                at += c.nodes[i]
                    .echo(roster, &mut c.roots[i], &mut echoes[at..])
                    .unwrap();
            }
        }
        (echoes, at)
    }

    fn gf_inv(a: u8) -> u8 {
        let mut result = 1u8;
        for _ in 0..254 {
            result = gf_mul(result, a);
        }
        result
    }

    /// Test-only Lagrange interpolation at zero.
    fn interpolate(points: &[(u8, [u8; 32])]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, (xi, value)) in points.iter().enumerate() {
            let mut coefficient = 1u8;
            for (j, (xj, _)) in points.iter().enumerate() {
                if i != j {
                    coefficient = gf_mul(coefficient, gf_mul(*xj, gf_inv(xj ^ xi)));
                }
            }
            for (byte, v) in out.iter_mut().zip(value) {
                *byte ^= gf_mul(*v, coefficient);
            }
        }
        out
    }

    /// Shares of `dealer` and `kind` found in a set of encoded releases.
    fn released(
        releases: &[([u8; 256], usize)],
        dealer: u16,
        kind: u8,
    ) -> ([(u8, [u8; 32]); N], usize) {
        let mut points = [(0u8, [0u8; 32]); N];
        let mut count = 0;
        for (release, len) in releases {
            let holder = u16::from_le_bytes([release[0], release[1]]);
            for entry in release[RELEASE_FIXED_BYTES..*len].chunks_exact(RELEASE_ENTRY_BYTES) {
                if u16::from_le_bytes([entry[0], entry[1]]) == dealer && entry[2] == kind {
                    points[count] = (holder as u8, entry[3..].try_into().unwrap());
                    count += 1;
                }
            }
        }
        (points, count)
    }

    #[test]
    fn object_sizes_match_the_host_size_model() {
        assert_eq!(share_deal_len(32), 5_723);
        assert_eq!(share_deal_len(64), 11_483);
        assert_eq!(SHARE_DELIVERY_BYTES, 156);
        assert_eq!(ROSTER_ECHO_BYTES, 20);
        assert_eq!(ROSTER_BYTES, 26);
        assert_eq!(unmask_release_len(32), 1_165);
        assert_eq!(masked_input_len(4), 49);
        // Round state for the normative profile stays under 4 kB, and the
        // pairwise roots of 31 peers take one more.
        const {
            assert!(core::mem::size_of::<SensorSecAgg<32>>() < 4 * 1024);
            assert!(core::mem::size_of::<RootTable<32>>() < 1100);
            assert!(core::mem::size_of::<SensorSecAgg<64>>() < 8 * 1024);
        }
    }

    #[test]
    fn full_round_releases_shares_that_reconstruct_the_self_masks() {
        let mut c = cluster();
        let readings = [[21, 55], [24, 60], [19, 48], [27, 52], [23, 57]];
        deal_all(&mut c, 1);
        let seeds: [[u8; 32]; N] = core::array::from_fn(|i| c.nodes[i].round.self_mask_seed);
        let masked = mask_all(&mut c, &readings);
        assert_ne!(masked[0], readings[0]);

        let context = c.nodes[0].context(1);
        let roster = roster(&context, all(5), all(5));
        let (echoes, echo_len) = echo_all(&mut c, &roster);
        assert_eq!(echo_len, N * (N - 1) * ROSTER_ECHO_BYTES);
        let mut releases = [([0u8; 256], 0usize); N];
        for i in 0..N {
            let (out, len) = &mut releases[i];
            *len = c.nodes[i]
                .release(&roster, &echoes[..echo_len], &mut c.roots[i], out)
                .unwrap();
            assert_eq!(*len, unmask_release_len(N));
            // Released secrets are gone from the node.
            assert_eq!(c.nodes[i].round.self_mask_seed, [0; 32]);
            assert!(c.nodes[i].round.held.iter().all(|pair| *pair == [0; 64]));
        }

        // Any threshold of released self-mask shares rebuilds the seed the
        // dealer masked with, and removing those masks leaves the sum.
        let mut sum = [0u32; DIMS];
        for values in &masked {
            for (total, value) in sum.iter_mut().zip(values) {
                *total = total.wrapping_add(*value);
            }
        }
        for dealer in 1..=N as u16 {
            let (points, count) = released(&releases, dealer, SELF_MASK);
            assert_eq!(count, N);
            let seed = interpolate(&points[..usize::from(T)]);
            assert_eq!(seed, seeds[usize::from(dealer) - 1]);
            assert_eq!(interpolate(&points[1..=usize::from(T)]), seed);
            apply_stream(&mut sum, &seed, 1, false);
            // No recovery share is released for a survivor.
            assert_eq!(released(&releases, dealer, RECOVERY).1, 0);
        }
        assert_eq!(sum, [114, 272]);
    }

    #[test]
    fn deal_is_refused_for_a_replayed_epoch_and_a_short_buffer_costs_nothing() {
        let mut c = cluster();
        let mut out = [0u8; DEAL];
        assert_eq!(
            c.nodes[0].deal(1, &mut c.roots[0], &mut c.rng, &mut out[..DEAL - 1]),
            Err(Error::Capacity)
        );
        assert_eq!(c.nodes[0].last_epoch(), 0);
        c.nodes[0]
            .deal(1, &mut c.roots[0], &mut c.rng, &mut out)
            .unwrap();
        assert_eq!(c.nodes[0].last_epoch(), 1);
        assert_eq!(
            c.nodes[0].deal(1, &mut c.roots[0], &mut c.rng, &mut out),
            Err(Error::Replay)
        );
        // Another node's root store is refused.
        assert_eq!(
            c.nodes[0].deal(2, &mut c.roots[1], &mut c.rng, &mut out),
            Err(Error::InvalidState)
        );
        let resumed = SensorSecAgg::<8>::resume(&c.roots[0], T, 9).unwrap();
        assert_eq!(resumed.last_epoch(), 9);
    }

    #[test]
    fn epoch_secrets_are_fresh_and_a_failed_deal_leaves_nothing_behind() {
        struct Failing(u8);
        impl Entropy for Failing {
            fn fill(&mut self, output: &mut [u8]) -> Result<()> {
                if self.0 == 0 {
                    return Err(Error::EntropyHealth);
                }
                self.0 -= 1;
                output.fill(0x5a);
                Ok(())
            }
        }
        let mut c = cluster();
        let mut first = [0u8; DEAL];
        let mut second = [0u8; DEAL];
        c.nodes[0]
            .deal(1, &mut c.roots[0], &mut c.rng, &mut first)
            .unwrap();
        c.nodes[0]
            .deal(2, &mut c.roots[0], &mut c.rng, &mut second)
            .unwrap();
        assert_ne!(first[13..77], second[13..77]);

        // Entropy fails on the fourth draw, between the two polynomials.
        let mut out = [0xffu8; DEAL];
        assert_eq!(
            c.nodes[0].deal(3, &mut c.roots[0], &mut Failing(3), &mut out),
            Err(Error::EntropyHealth)
        );
        assert!(out.iter().all(|byte| *byte == 0));
        assert_eq!(c.nodes[0].last_epoch(), 3);
        assert!(!c.nodes[0].round.active);
        assert!(c.nodes[0].scratch.iter().all(|row| *row == [0; 32]));
        assert!(c.nodes[0].round.held.iter().all(|pair| *pair == [0; 64]));
        let mut masked = [0u8; 64];
        assert_eq!(
            c.nodes[0].mask(all(5), &[1, 2], &mut c.roots[0], &mut masked),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn share_delivery_is_bound_to_dealer_holder_context_and_commitments() {
        let mut c = cluster();
        let mut deals = [[0u8; DEAL]; N];
        for i in 0..N {
            c.nodes[i]
                .deal(1, &mut c.roots[i], &mut c.rng, &mut deals[i])
                .unwrap();
        }
        let good = delivery(&deals[1], N, 1);
        // Addressed to another holder, a flipped ciphertext bit, a wrong
        // commitment, a foreign context, a dealer outside the roster, self.
        assert_eq!(
            c.nodes[0].receive_share(&delivery(&deals[1], N, 3), &mut c.roots[0]),
            Err(Error::Authentication)
        );
        let mut tampered = good;
        tampered[80] ^= 1;
        assert_eq!(
            c.nodes[0].receive_share(&tampered, &mut c.roots[0]),
            Err(Error::Authentication)
        );
        let mut tampered = good;
        tampered[20] ^= 1;
        assert_eq!(
            c.nodes[0].receive_share(&tampered, &mut c.roots[0]),
            Err(Error::InvalidShare)
        );
        let mut tampered = good;
        tampered[7] ^= 1;
        assert_eq!(
            c.nodes[0].receive_share(&tampered, &mut c.roots[0]),
            Err(Error::InvalidState)
        );
        let mut tampered = good;
        tampered[0] = 9;
        assert_eq!(
            c.nodes[0].receive_share(&tampered, &mut c.roots[0]),
            Err(Error::Roster)
        );
        tampered[0] = 1;
        assert_eq!(
            c.nodes[0].receive_share(&tampered, &mut c.roots[0]),
            Err(Error::Roster)
        );
        assert_eq!(
            c.nodes[0].receive_share(&good[..155], &mut c.roots[0]),
            Err(Error::Malformed)
        );
        c.nodes[0].receive_share(&good, &mut c.roots[0]).unwrap();
        assert_eq!(
            c.nodes[0].receive_share(&good, &mut c.roots[0]),
            Err(Error::Duplicate)
        );
    }

    #[test]
    fn mask_is_one_time_and_needs_a_threshold_sized_participant_set() {
        let mut c = cluster();
        deal_all(&mut c, 1);
        let mut out = [0u8; 64];
        let node = &mut c.nodes[1];
        let roots = &mut c.roots[1];
        assert_eq!(
            node.mask(0b00011, &[1, 2], roots, &mut out),
            Err(Error::Threshold)
        );
        assert_eq!(
            node.mask(0b11101, &[1, 2], roots, &mut out),
            Err(Error::Roster)
        );
        assert_eq!(
            node.mask(0b111111, &[1, 2], roots, &mut out),
            Err(Error::Roster)
        );
        assert_eq!(
            node.mask(all(5), &[], roots, &mut out),
            Err(Error::InvalidConfiguration)
        );
        assert_eq!(
            node.mask(all(5), &[1, 2], roots, &mut out[..40]),
            Err(Error::Capacity)
        );
        node.mask(all(5), &[1, 2], roots, &mut out).unwrap();
        assert_eq!(
            node.mask(all(5), &[1, 2], roots, &mut out),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn roster_must_be_signed_and_must_match_what_the_node_masked_against() {
        let mut c = cluster();
        deal_all(&mut c, 1);
        let context = c.nodes[0].context(1);
        let mut echoes = [0u8; 128];

        let mut unsigned = signed_roster(&context, all(5), all(5));
        unsigned[29] ^= 1;
        assert_eq!(
            VerifiedRoster::verify(&unsigned, &[], &mut MockSignatures),
            Err(Error::Authentication)
        );
        assert_eq!(
            VerifiedRoster::verify(&unsigned[..27], &[], &mut MockSignatures),
            Err(Error::Malformed)
        );
        assert_eq!(
            VerifiedRoster::verify(&unsigned[..29], &[], &mut MockSignatures),
            Err(Error::Malformed)
        );

        // A node that has not masked does not echo.
        assert_eq!(
            c.nodes[0].echo(
                &roster(&context, all(5), all(5)),
                &mut c.roots[0],
                &mut echoes
            ),
            Err(Error::Roster)
        );
        mask_all(&mut c, &[[1, 1]; N]);
        let node = &mut c.nodes[0];
        let roots = &mut c.roots[0];
        // Other participant set, node not a survivor, survivor outside the
        // participants, too few survivors, another epoch.
        for (participants, survivors, expected) in [
            (0b01111, 0b01111, Error::Roster),
            (0b11111, 0b11110, Error::Roster),
            (0b11111, 0b111111, Error::Roster),
            (0b11111, 0b00011, Error::Threshold),
        ] {
            assert_eq!(
                node.echo(
                    &roster(&context, participants, survivors),
                    roots,
                    &mut echoes
                ),
                Err(expected)
            );
        }
        let other_epoch = node.context(2);
        assert_eq!(
            node.echo(&roster(&other_epoch, all(5), all(5)), roots, &mut echoes),
            Err(Error::Roster)
        );
        assert_eq!(
            node.echo(&roster(&context, all(5), all(5)), roots, &mut echoes[..79]),
            Err(Error::Capacity)
        );
        assert_eq!(
            node.echo(&roster(&context, all(5), all(5)), roots, &mut echoes),
            Ok(80)
        );
    }

    #[test]
    fn node_refuses_a_second_roster_and_never_releases_for_it() {
        let mut c = cluster();
        deal_all(&mut c, 1);
        mask_all(&mut c, &[[1, 1]; N]);
        let context = c.nodes[0].context(1);
        let first = roster(&context, all(5), 0b01111);
        let second = roster(&context, all(5), 0b10111);
        let (echoes, len) = echo_all(&mut c, &first);
        let mut out = [0u8; 256];
        assert_eq!(
            c.nodes[0].echo(&second, &mut c.roots[0], &mut out),
            Err(Error::Equivocation)
        );
        assert_eq!(
            c.nodes[0].release(&second, &echoes[..len], &mut c.roots[0], &mut out),
            Err(Error::Equivocation)
        );
        // Echoing the same roster again is harmless.
        assert_eq!(c.nodes[0].echo(&first, &mut c.roots[0], &mut out), Ok(60));
        // Node 5 never echoed: it cannot release even with a full quorum.
        assert_eq!(
            c.nodes[4].release(&second, &echoes[..len], &mut c.roots[4], &mut out),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn release_needs_a_quorum_of_valid_echoes_and_happens_once() {
        let mut c = cluster();
        deal_all(&mut c, 1);
        mask_all(&mut c, &[[1, 1]; N]);
        let context = c.nodes[0].context(1);
        // Sensor 5 dropped after masking.
        let roster = roster(&context, all(5), 0b01111);
        let (echoes, len) = echo_all(&mut c, &roster);
        let mut out = [0u8; 256];

        // Only one valid echo reaches sensor 1: two of three are forged.
        let mut forged = echoes;
        for echo in forged[..len].chunks_exact_mut(ROSTER_ECHO_BYTES) {
            let sender = u16::from_le_bytes([echo[0], echo[1]]);
            if u16::from_le_bytes([echo[2], echo[3]]) == 1 && sender != 2 {
                echo[10] ^= 1;
            }
        }
        assert_eq!(
            c.nodes[0].release(&roster, &forged[..len], &mut c.roots[0], &mut out),
            Err(Error::Threshold)
        );
        // Repeating one sender's echo does not make a quorum either.
        let mut repeated = [0u8; 60];
        for chunk in repeated.chunks_exact_mut(ROSTER_ECHO_BYTES) {
            let source = forged[..len]
                .chunks_exact(ROSTER_ECHO_BYTES)
                .find(|echo| echo[..4] == [2, 0, 1, 0])
                .unwrap();
            chunk.copy_from_slice(source);
        }
        assert_eq!(
            c.nodes[0].release(&roster, &repeated, &mut c.roots[0], &mut out),
            Err(Error::Threshold)
        );
        assert_eq!(
            c.nodes[0].release(&roster, &echoes[..len - 1], &mut c.roots[0], &mut out),
            Err(Error::Malformed)
        );
        assert_eq!(
            c.nodes[0].release(&roster, &echoes[..len], &mut c.roots[0], &mut out[..100]),
            Err(Error::Capacity)
        );

        let released_len = c.nodes[0]
            .release(&roster, &echoes[..len], &mut c.roots[0], &mut out)
            .unwrap();
        assert_eq!(released_len, unmask_release_len(5));
        assert_eq!(out[44], 5);
        // Four self-mask shares for the survivors, one recovery share for
        // the dropout, and no dealer in both groups.
        let entries = out[RELEASE_FIXED_BYTES..released_len].chunks_exact(RELEASE_ENTRY_BYTES);
        let kinds: [(u16, u8); 5] = {
            let mut kinds = [(0, 0); 5];
            for (slot, entry) in kinds.iter_mut().zip(entries) {
                *slot = (u16::from_le_bytes([entry[0], entry[1]]), entry[2]);
            }
            kinds
        };
        assert_eq!(kinds, [(1, 1), (2, 1), (3, 1), (4, 1), (5, 2)]);

        // A second release is refused, and so is any late share.
        assert_eq!(
            c.nodes[0].release(&roster, &echoes[..len], &mut c.roots[0], &mut out),
            Err(Error::InvalidState)
        );
        let mut delivery_after = [0u8; SHARE_DELIVERY_BYTES];
        delivery_after[2..12].copy_from_slice(&context.encode());
        assert_eq!(
            c.nodes[0].receive_share(&delivery_after, &mut c.roots[0]),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn echo_for_one_roster_does_not_count_for_another() {
        let mut c = cluster();
        deal_all(&mut c, 1);
        mask_all(&mut c, &[[1, 1]; N]);
        let context = c.nodes[0].context(1);
        let shown_to_one = roster(&context, all(5), 0b01111);
        let shown_to_others = roster(&context, all(5), 0b11111);
        let mut out = [0u8; 256];
        let mut echoes = [0u8; 400];
        let mut at = 0;
        for i in 1..N {
            at += c.nodes[i]
                .echo(&shown_to_others, &mut c.roots[i], &mut echoes[at..])
                .unwrap();
        }
        c.nodes[0]
            .echo(&shown_to_one, &mut c.roots[0], &mut out)
            .unwrap();
        // Every echo sensor 1 receives is for the other roster.
        assert_eq!(
            c.nodes[0].release(&shown_to_one, &echoes[..at], &mut c.roots[0], &mut out),
            Err(Error::Threshold)
        );
    }

    #[test]
    fn dropout_recovery_shares_reconstruct_the_recovery_seed_only() {
        let mut c = cluster();
        let deals = deal_all(&mut c, 4);
        mask_all(&mut c, &[[3, 4]; N]);
        let context = c.nodes[0].context(4);
        let roster = roster(&context, all(5), 0b01111);
        let (echoes, len) = echo_all(&mut c, &roster);
        let mut releases = [([0u8; 256], 0usize); N];
        for i in 0..4 {
            let (out, release_len) = &mut releases[i];
            *release_len = c.nodes[i]
                .release(&roster, &echoes[..len], &mut c.roots[i], out)
                .unwrap();
        }
        // Sensor 5's recovery seed matches its published commitment, and no
        // self-mask share of sensor 5 was released.
        let (points, count) = released(&releases[..4], 5, RECOVERY);
        assert_eq!(count, 4);
        assert_eq!(released(&releases[..4], 5, SELF_MASK).1, 0);
        let recovery = interpolate(&points[..usize::from(T)]);
        let recovery_context = share_context(RECOVERY, &context.encode(), 5);
        assert_eq!(
            secret_commitment(&recovery_context, &recovery).as_slice(),
            &deals[4][45..77]
        );
        // The hint for sensor 1 opens to the pairwise seed both ends derive.
        let directional = directional_context(&context.encode(), 5, 1);
        let mut pad = [0u8; 32];
        xof_keyed(
            &recovery,
            &[
                KDF_LABEL,
                &[RECOVERY_PAD_LABEL.len() as u8],
                RECOVERY_PAD_LABEL,
                &directional,
            ],
            &mut pad,
        );
        let hint = &deals[4][DEAL_FIXED_BYTES + N * DEAL_COMMITMENT_ENTRY_BYTES + 82..][..32];
        let mut seed = [0u8; 32];
        for (byte, (h, p)) in seed.iter_mut().zip(hint.iter().zip(&pad)) {
            *byte = h ^ p;
        }
        assert_eq!(seed, pair_mask_seed(&mut c.roots[0], 5, 4).unwrap());
        assert_ne!(seed, pair_mask_seed(&mut c.roots[0], 5, 5).unwrap());
    }

    #[test]
    fn configuration_is_validated() {
        let table: RootTable<8> = root_table(5, 1, 1);
        assert_eq!(
            SensorSecAgg::<8>::new(&table, 2).err(),
            Some(Error::InvalidConfiguration)
        );
        assert_eq!(
            SensorSecAgg::<8>::new(&table, 6).err(),
            Some(Error::InvalidConfiguration)
        );
        // Identifiers above the capacity of the state machine are refused.
        assert_eq!(
            SensorSecAgg::<4>::new(&table, 3).err(),
            Some(Error::Capacity)
        );
        assert_eq!(
            RootTable::<8>::new(1, 1, 9).err(),
            Some(Error::InvalidConfiguration)
        );
        let mut table = RootTable::<8>::new(1, 1, 2).unwrap();
        assert_eq!(
            SensorSecAgg::<8>::new(&table, 2).err(),
            Some(Error::InvalidConfiguration)
        );
        assert_eq!(table.install(2, &[1; 32]), Err(Error::InvalidConfiguration));
        assert_eq!(table.install(9, &[1; 32]), Err(Error::InvalidConfiguration));
        table.install(1, &[1; 32]).unwrap();
        assert_eq!(table.install(1, &[2; 32]), Err(Error::Duplicate));
        let mut out = [0u8; 16];
        assert_eq!(table.derive(3, &[b"x"], &mut out), Err(Error::Roster));
        assert_eq!(validate_threshold(32, 22), Ok(()));
        assert_eq!(validate_threshold(32, 16), Err(Error::InvalidConfiguration));
    }
}
