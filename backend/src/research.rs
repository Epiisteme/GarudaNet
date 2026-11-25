//! Executable research profile for the doctoral GarudaNet experiments.
//!
//! This module deliberately separates host-verifiable protocol evidence from
//! physical MCU, RF and side-channel evidence. It provides falsifiable
//! security cases and repeatable performance measurements without claiming
//! that a desktop run proves properties of deployed hardware.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, NodeId, Reading, Seed,
    aggregation::{
        Entropy, OsEntropy, PairwiseRoots, RosterEcho, SecAggNode, ShareDeal, ShareDelivery,
        Submission, SurvivorRoster, UnmaskRelease, collusion_bound, mask_reading, unmask,
    },
    crypto::{AeadKey, hash, open, os_random, seal, xof},
    demo::run_five_node_gateway_demo,
    error::{Error, Result},
    join::SessionKeys,
    protocol::{Aggregator, AttestationSigner, AttestationVerifier},
    rounds::{Downlink, GatewayRounds, SensorRounds, VolatileEpoch, share_deliveries_len},
    transport::{ObjectKind, fragment_count, framed_len},
};

pub const RESEARCH_PROFILE: &str = "GARUDA-PQ-CRASH-SECAGG-1";
pub const REQUIRED_SUITE: u16 = 0x0001;

fn reading_bytes(reading: &[u32]) -> Vec<u8> {
    reading
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// A secure-element/TrustZone attestation that the sensor checked a private
/// reading against public bounds before masking it. This is not a zero-
/// knowledge proof: it relies on the attestor's isolation boundary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestedRangeProof {
    pub node: NodeId,
    pub epoch: Epoch,
    pub dimensions: u8,
    pub lower: u32,
    pub upper: u32,
    pub reading_commitment: Digest,
    pub masked_commitment: Digest,
    pub signature: Vec<u8>,
}

impl AttestedRangeProof {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"GarudaNet/attested-range/v1".to_vec();
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.push(self.dimensions);
        out.extend_from_slice(&self.lower.to_le_bytes());
        out.extend_from_slice(&self.upper.to_le_bytes());
        out.extend_from_slice(&self.reading_commitment);
        out.extend_from_slice(&self.masked_commitment);
        out
    }

    pub fn create(
        node: NodeId,
        epoch: Epoch,
        reading: &[u32],
        lower: u32,
        upper: u32,
        masked_commitment: Digest,
        attestor: &impl AttestationSigner,
    ) -> Result<Self> {
        if reading.is_empty()
            || reading.len() > garudanet_core::MAX_DIMENSIONS
            || lower > upper
            || reading.iter().any(|value| !(lower..=upper).contains(value))
        {
            return Err(Error::Integrity);
        }
        let mut proof = Self {
            node,
            epoch,
            dimensions: reading.len() as u8,
            lower,
            upper,
            reading_commitment: hash(&[
                b"GarudaNet/private-reading/v1",
                &node.to_le_bytes(),
                &epoch.to_le_bytes(),
                &reading_bytes(reading),
            ]),
            masked_commitment,
            signature: Vec::new(),
        };
        proof.signature = attestor.sign(&proof.signing_bytes());
        Ok(proof)
    }

    pub fn verify(
        &self,
        expected_node: NodeId,
        expected_epoch: Epoch,
        expected_masked_commitment: &Digest,
        verifier: &impl AttestationVerifier,
    ) -> Result<()> {
        if self.node != expected_node
            || self.epoch != expected_epoch
            || self.dimensions == 0
            || usize::from(self.dimensions) > garudanet_core::MAX_DIMENSIONS
            || self.lower > self.upper
            || &self.masked_commitment != expected_masked_commitment
            || !verifier.verify(&self.signing_bytes(), &self.signature)
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VectorManifest {
    pub dimensions: u8,
    pub total_bytes: u32,
    pub object_digest: Digest,
    pub fragment_digests: Vec<Digest>,
}

impl VectorManifest {
    pub fn build(reading: &[u32], fragment_bytes: usize) -> Result<(Self, Vec<Vec<u8>>)> {
        if reading.is_empty()
            || reading.len() > garudanet_core::MAX_DIMENSIONS
            || fragment_bytes == 0
            || fragment_bytes > garudanet_core::FRAGMENT_BYTES
        {
            return Err(Error::InvalidConfig("invalid vector fragment profile"));
        }
        let bytes = reading_bytes(reading);
        let fragments: Vec<Vec<u8>> = bytes.chunks(fragment_bytes).map(<[u8]>::to_vec).collect();
        if fragments.len() > garudanet_core::MAX_FRAGMENTS {
            return Err(Error::InvalidConfig("fragment capacity exceeded"));
        }
        Ok((
            Self {
                dimensions: reading.len() as u8,
                total_bytes: bytes.len() as u32,
                object_digest: hash(&[b"GarudaNet/vector/v1", &bytes]),
                fragment_digests: fragments
                    .iter()
                    .map(|fragment| hash(&[b"GarudaNet/vector-fragment/v1", fragment]))
                    .collect(),
            },
            fragments,
        ))
    }

    pub fn verify(&self, fragments: &[Vec<u8>]) -> Result<Reading> {
        if fragments.len() != self.fragment_digests.len()
            || fragments
                .iter()
                .zip(&self.fragment_digests)
                .any(|(fragment, digest)| {
                    hash(&[b"GarudaNet/vector-fragment/v1", fragment]) != *digest
                })
        {
            return Err(Error::FragmentConflict);
        }
        let bytes: Vec<u8> = fragments.iter().flatten().copied().collect();
        if bytes.len() != self.total_bytes as usize
            || bytes.len() != usize::from(self.dimensions) * 4
            || hash(&[b"GarudaNet/vector/v1", &bytes]) != self.object_digest
        {
            return Err(Error::Integrity);
        }
        Ok(bytes
            .chunks_exact(4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
            .collect())
    }
}

/// Robustly combines already-private shard aggregates. Individual sensor
/// readings never enter this function; robustness is at the shard level.
pub fn coordinate_trimmed_mean(shards: &[Reading], trim: usize) -> Result<Reading> {
    let dimensions = shards.first().map_or(0, Vec::len);
    if dimensions == 0
        || shards.iter().any(|shard| shard.len() != dimensions)
        || trim * 2 >= shards.len()
    {
        return Err(Error::InvalidConfig("invalid robust aggregation profile"));
    }
    let mut result = Vec::with_capacity(dimensions);
    for dimension in 0..dimensions {
        let mut values: Vec<u32> = shards.iter().map(|shard| shard[dimension]).collect();
        values.sort_unstable();
        let kept = &values[trim..values.len() - trim];
        let sum: u64 = kept.iter().map(|value| u64::from(*value)).sum();
        result.push((sum / kept.len() as u64) as u32);
    }
    Ok(result)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeakageAccount {
    pub roster_identifiers: usize,
    pub protected_frame_sizes: Vec<usize>,
    pub timing_bucket_ms: u32,
    pub dropout_count: usize,
    pub released_dimensions: usize,
    pub individual_readings_released: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetProposal {
    pub epoch: Epoch,
    pub generation: u32,
    pub suite: u16,
    pub transcript: Digest,
    pub root: Seed,
    pub approvals: BTreeSet<NodeId>,
}

#[derive(Debug, Clone)]
pub struct GroupRatchet {
    epoch: Epoch,
    generation: u32,
    root: Seed,
    pending: Option<RatchetProposal>,
    revoked: BTreeSet<NodeId>,
}

impl GroupRatchet {
    pub fn new(epoch: Epoch, root: Seed) -> Self {
        Self {
            epoch,
            generation: 0,
            root,
            pending: None,
            revoked: BTreeSet::new(),
        }
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn derive_node_key(&self, node: NodeId) -> Result<AeadKey> {
        if self.revoked.contains(&node) {
            return Err(Error::Authentication);
        }
        let mut key = [0u8; 16];
        xof(
            &[
                &self.root,
                b"GarudaNet/group-node-key/v1",
                &self.epoch.to_le_bytes(),
                &node.to_le_bytes(),
            ],
            &mut key,
        );
        Ok(key)
    }

    pub fn begin_recovery(
        &mut self,
        next_epoch: Epoch,
        suite: u16,
        fresh_pq_secret: &[u8],
        transcript: Digest,
        approvals: BTreeSet<NodeId>,
        approval_threshold: usize,
    ) -> Result<()> {
        if suite != REQUIRED_SUITE {
            return Err(Error::Downgrade);
        }
        if self.pending.is_some()
            || next_epoch <= self.epoch
            || approvals.len() < approval_threshold
            || fresh_pq_secret.len() < 32
        {
            return Err(Error::InvalidState);
        }
        let mut root = [0u8; 32];
        xof(
            &[
                &self.root,
                fresh_pq_secret,
                b"GarudaNet/post-compromise-recovery/v1",
                &transcript,
                &next_epoch.to_le_bytes(),
            ],
            &mut root,
        );
        self.pending = Some(RatchetProposal {
            epoch: next_epoch,
            generation: self.generation + 1,
            suite,
            transcript,
            root,
            approvals,
        });
        Ok(())
    }

    pub fn commit(&mut self) -> Result<()> {
        let pending = self.pending.take().ok_or(Error::InvalidState)?;
        self.root.zeroize();
        self.root = pending.root;
        self.epoch = pending.epoch;
        self.generation = pending.generation;
        Ok(())
    }

    pub fn abort(&mut self) {
        if let Some(mut pending) = self.pending.take() {
            pending.root.zeroize();
        }
    }

    pub fn revoke(&mut self, node: NodeId) {
        self.revoked.insert(node);
    }
}

impl Drop for GroupRatchet {
    fn drop(&mut self) {
        self.root.zeroize();
        self.abort();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplaySnapshot {
    pub epoch: Epoch,
    pub highest_sequence: u32,
    pub bitmap: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnifiedCryptoState {
    pub epoch: Epoch,
    pub active_generation: u32,
    pub pending_generation: Option<u32>,
    pub replay: ReplaySnapshot,
    pub roster_digest: Digest,
    pub commitments_digest: Digest,
    pub firmware_version: u32,
    pub configuration_version: u32,
    pub journal_head: Digest,
    pub erased_through_generation: u32,
}

impl UnifiedCryptoState {
    pub fn validate_successor(&self, previous: &Self) -> Result<()> {
        if self.epoch < previous.epoch
            || self.active_generation < previous.active_generation
            || self.firmware_version < previous.firmware_version
            || self.configuration_version < previous.configuration_version
            || self.erased_through_generation < previous.erased_through_generation
            || self.replay.epoch != self.epoch
            || self.erased_through_generation + 1 < self.active_generation
            || self.pending_generation == Some(self.active_generation)
        {
            return Err(Error::Replay);
        }
        Ok(())
    }

    pub fn begin_rekey(&self) -> Result<Self> {
        if self.pending_generation.is_some() {
            return Err(Error::InvalidState);
        }
        let mut next = self.clone();
        next.pending_generation = Some(self.active_generation + 1);
        Ok(next)
    }

    pub fn commit_rekey(&self, next_epoch: Epoch, journal_head: Digest) -> Result<Self> {
        let pending = self.pending_generation.ok_or(Error::InvalidState)?;
        if next_epoch <= self.epoch {
            return Err(Error::Replay);
        }
        let mut next = self.clone();
        next.epoch = next_epoch;
        next.active_generation = pending;
        next.pending_generation = None;
        next.erased_through_generation = pending - 1;
        next.replay = ReplaySnapshot {
            epoch: next_epoch,
            highest_sequence: 0,
            bitmap: 0,
        };
        next.journal_head = journal_head;
        next.validate_successor(self)?;
        Ok(next)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrashPhase {
    Prepared,
    SlotWritten,
    CounterAdvanced,
    KeysErased,
    Committed,
}

/// What recovery still owes after it has chosen the state to boot.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStep {
    /// Nothing: the chosen state is complete.
    Nothing,
    /// The old generation's keys are not yet erased. They must be erased,
    /// and the transition committed, before the node operates.
    EraseOldKeysThenCommit,
    /// The keys are erased; the commit record is still to be written.
    Commit,
}

/// Outcome of recovery after a crash during a rekey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    pub state: UnifiedCryptoState,
    pub owed: RecoveryStep,
}

/// Chooses the state to boot after a crash during a rekey from `stable` to
/// `candidate`. `hardware_counter` is the monotonic epoch counter and
/// `phase` is the last step the journal recorded.
///
/// The counter alone decides which state boots, as in the lifecycle model,
/// because on a device the counter and the journal are separate writes and
/// a crash can fall between them.
///
/// * While the counter names the stable epoch the stable state boots
///   (`Restart`). The candidate, which may be torn, is not looked at, and
///   it does not matter whether the journal still says *slot written* or
///   already says *counter advanced*.
/// * Once the counter names the candidate's epoch the stable state can
///   never boot again, so recovery rolls forward (`RestartRekey`), whatever
///   the journal says. The candidate must be the next generation at a later
///   epoch with no rekey pending and, unless the transition was already
///   committed, a fresh replay window. Failing closed here would keep every
///   safety invariant and strand the node.
///
/// The journal phase says what is still owed after a roll-forward: erasure
/// of the old generation and the commit, the commit alone, or nothing. Two
/// inputs are refused: a counter that names neither epoch, and a journal
/// that records the old generation as erased while the counter still names
/// the stable epoch, since the keys the stable state needs are then gone.
///
/// This is the rule for a boot during or right after a transition. It is
/// exercised by the `crash_consistency` case and is not wired to the
/// storage layer's slot selection.
pub fn recover_interrupted_transition(
    stable: &UnifiedCryptoState,
    candidate: &UnifiedCryptoState,
    hardware_counter: Epoch,
    phase: CrashPhase,
) -> Result<Recovered> {
    if hardware_counter == stable.epoch {
        if matches!(phase, CrashPhase::KeysErased | CrashPhase::Committed) {
            return Err(Error::InvalidState);
        }
        return Ok(Recovered {
            state: stable.clone(),
            owed: RecoveryStep::Nothing,
        });
    }
    candidate.validate_successor(stable)?;
    let committed = phase == CrashPhase::Committed;
    if candidate.epoch <= stable.epoch
        || hardware_counter != candidate.epoch
        || candidate.active_generation != stable.active_generation + 1
        || candidate.pending_generation.is_some()
        || (!committed && (candidate.replay.highest_sequence != 0 || candidate.replay.bitmap != 0))
    {
        return Err(Error::Replay);
    }
    Ok(Recovered {
        state: candidate.clone(),
        owed: match phase {
            CrashPhase::Prepared | CrashPhase::SlotWritten | CrashPhase::CounterAdvanced => {
                RecoveryStep::EraseOldKeysThenCommit
            }
            CrashPhase::KeysErased => RecoveryStep::Commit,
            CrashPhase::Committed => RecoveryStep::Nothing,
        },
    })
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityFloor {
    pub suite: u16,
    pub max_rekey_epochs: u16,
    pub min_redundancy: u8,
    pub min_threshold_bps: u16,
    pub max_fragment_bytes: u8,
}

impl Default for SecurityFloor {
    fn default() -> Self {
        Self {
            suite: REQUIRED_SUITE,
            max_rekey_epochs: 64,
            min_redundancy: 1,
            min_threshold_bps: 5_001,
            max_fragment_bytes: 64,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticatedTelemetry {
    pub battery_percent: u8,
    pub packet_loss_bps: u16,
    pub compromise_risk_bps: u16,
    pub congestion_bps: u16,
    pub authenticated: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdaptivePolicy {
    pub suite: u16,
    pub rekey_epochs: u16,
    pub batch_size: u8,
    pub fragment_bytes: u8,
    pub redundancy: u8,
    pub retransmission_budget: u8,
    pub threshold: u8,
    pub estimated_energy_units: u32,
}

pub fn select_adaptive_policy(
    members: u8,
    telemetry: AuthenticatedTelemetry,
    floor: SecurityFloor,
) -> Result<AdaptivePolicy> {
    if !telemetry.authenticated
        || members < 2
        || telemetry.battery_percent > 100
        || telemetry.packet_loss_bps > 10_000
        || telemetry.compromise_risk_bps > 10_000
        || telemetry.congestion_bps > 10_000
        || floor.suite != REQUIRED_SUITE
    {
        return Err(Error::Authentication);
    }
    let high_risk = telemetry.compromise_risk_bps >= 4_000;
    let lossy = telemetry.packet_loss_bps >= 1_500;
    let constrained = telemetry.battery_percent <= 25 || telemetry.congestion_bps >= 5_000;
    let threshold = (u32::from(members) * u32::from(floor.min_threshold_bps))
        .div_ceil(10_000)
        .max(u32::from(members / 2 + 1)) as u8;
    let rekey_epochs = if high_risk {
        4
    } else if constrained {
        floor.max_rekey_epochs
    } else {
        16
    }
    .min(floor.max_rekey_epochs);
    let redundancy = if lossy { 3 } else { floor.min_redundancy }.max(floor.min_redundancy);
    let fragment_bytes =
        if lossy { 48 } else { floor.max_fragment_bytes }.min(floor.max_fragment_bytes);
    let batch_size = if constrained { 8 } else { 4 };
    let retransmission_budget = if lossy { 4 } else { 2 };
    let estimated_energy_units = 1000 / u32::from(batch_size)
        + 25 * u32::from(redundancy)
        + 640 / u32::from(rekey_epochs.max(1));
    Ok(AdaptivePolicy {
        suite: floor.suite,
        rekey_epochs,
        batch_size,
        fragment_bytes,
        redundancy,
        retransmission_budget,
        threshold,
        estimated_energy_units,
    })
}

fn cbor_uint(major: u8, value: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    match value {
        0..=23 => out.push(prefix | value as u8),
        24..=0xff => out.extend_from_slice(&[prefix | 24, value as u8]),
        0x100..=0xffff => {
            out.push(prefix | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(prefix | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(prefix | 27);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn cbor_read(input: &[u8], cursor: &mut usize, major: u8) -> Result<u64> {
    let byte = *input.get(*cursor).ok_or(Error::InvalidFrame)?;
    *cursor += 1;
    if byte >> 5 != major {
        return Err(Error::InvalidFrame);
    }
    let value = match byte & 0x1f {
        value @ 0..=23 => u64::from(value),
        24 => {
            let value = *input.get(*cursor).ok_or(Error::InvalidFrame)?;
            *cursor += 1;
            u64::from(value)
        }
        25 => {
            let end = *cursor + 2;
            let bytes = input.get(*cursor..end).ok_or(Error::InvalidFrame)?;
            *cursor = end;
            u64::from(u16::from_be_bytes(bytes.try_into().unwrap()))
        }
        26 => {
            let end = *cursor + 4;
            let bytes = input.get(*cursor..end).ok_or(Error::InvalidFrame)?;
            *cursor = end;
            u64::from(u32::from_be_bytes(bytes.try_into().unwrap()))
        }
        _ => return Err(Error::InvalidFrame),
    };
    Ok(value)
}

/// Canonical CBOR subset used by the constrained profile. The fixed integer
/// map keys are emitted in ascending order and every integer is shortest-form.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompactEnvelope {
    pub profile_version: u8,
    pub kind: u8,
    pub node: NodeId,
    pub epoch: Epoch,
    pub sequence: u32,
    pub payload: Vec<u8>,
}

impl CompactEnvelope {
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.payload.len());
        cbor_uint(5, 6, &mut out);
        for (key, value) in [
            (0, u64::from(self.profile_version)),
            (1, u64::from(self.kind)),
            (2, u64::from(self.node)),
            (3, u64::from(self.epoch)),
            (4, u64::from(self.sequence)),
        ] {
            cbor_uint(0, key, &mut out);
            cbor_uint(0, value, &mut out);
        }
        cbor_uint(0, 5, &mut out);
        cbor_uint(2, self.payload.len() as u64, &mut out);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode_canonical(input: &[u8]) -> Result<Self> {
        let mut cursor = 0usize;
        if cbor_read(input, &mut cursor, 5)? != 6 {
            return Err(Error::InvalidFrame);
        }
        let mut values = [0u64; 5];
        for expected_key in 0..5u64 {
            if cbor_read(input, &mut cursor, 0)? != expected_key {
                return Err(Error::InvalidFrame);
            }
            values[expected_key as usize] = cbor_read(input, &mut cursor, 0)?;
        }
        if cbor_read(input, &mut cursor, 0)? != 5 {
            return Err(Error::InvalidFrame);
        }
        let payload_len = cbor_read(input, &mut cursor, 2)? as usize;
        let payload = input
            .get(cursor..cursor + payload_len)
            .ok_or(Error::InvalidFrame)?
            .to_vec();
        cursor += payload_len;
        if cursor != input.len() {
            return Err(Error::InvalidFrame);
        }
        Ok(Self {
            profile_version: values[0].try_into().map_err(|_| Error::InvalidFrame)?,
            kind: values[1].try_into().map_err(|_| Error::InvalidFrame)?,
            node: values[2].try_into().map_err(|_| Error::InvalidFrame)?,
            epoch: values[3].try_into().map_err(|_| Error::InvalidFrame)?,
            sequence: values[4].try_into().map_err(|_| Error::InvalidFrame)?,
            payload,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoapDatagram {
    pub message_id: u16,
    pub token: [u8; 4],
    pub object: Vec<u8>,
}

impl CoapDatagram {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.object.len());
        out.extend_from_slice(&[0x44, 0x02]); // CoAP v1, CON, TKL=4, POST
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&self.token);
        out.push(0xff);
        out.extend_from_slice(&self.object);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < 9 || input[0] != 0x44 || input[1] != 0x02 || input[8] != 0xff {
            return Err(Error::InvalidFrame);
        }
        Ok(Self {
            message_id: u16::from_be_bytes(input[2..4].try_into().unwrap()),
            token: input[4..8].try_into().unwrap(),
            object: input[9..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedObject {
    pub partial_iv: u32,
    pub kid: NodeId,
    pub ciphertext: Vec<u8>,
}

impl ProtectedObject {
    pub fn seal(envelope: &CompactEnvelope, key: &AeadKey) -> Result<Self> {
        let partial_iv = envelope.sequence;
        let kid = envelope.node;
        let nonce = crate::crypto::nonce(1, kid, 0, envelope.epoch, partial_iv);
        let kid_bytes = kid.to_le_bytes();
        let partial_iv_bytes = partial_iv.to_le_bytes();
        let aad = [&kid_bytes[..], &partial_iv_bytes[..]].concat();
        Ok(Self {
            partial_iv,
            kid,
            ciphertext: seal(key, &nonce, &aad, &envelope.encode_canonical())?,
        })
    }

    pub fn open(&self, epoch: Epoch, key: &AeadKey) -> Result<CompactEnvelope> {
        let nonce = crate::crypto::nonce(1, self.kid, 0, epoch, self.partial_iv);
        let kid_bytes = self.kid.to_le_bytes();
        let partial_iv_bytes = self.partial_iv.to_le_bytes();
        let aad = [&kid_bytes[..], &partial_iv_bytes[..]].concat();
        CompactEnvelope::decode_canonical(&open(key, &nonce, &aad, &self.ciphertext)?)
    }
}

pub fn redundant_verify(mut verification: impl FnMut() -> bool) -> Result<()> {
    let first = verification();
    let second = verification();
    if first && second {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TvlaResult {
    pub max_abs_t: f64,
    pub threshold: f64,
    pub passed: bool,
    pub traces_per_class: usize,
}

pub fn welch_tvla(fixed: &[Vec<f64>], random: &[Vec<f64>]) -> Result<TvlaResult> {
    if fixed.len() < 2
        || random.len() < 2
        || fixed[0].is_empty()
        || fixed
            .iter()
            .chain(random)
            .any(|trace| trace.len() != fixed[0].len())
    {
        return Err(Error::InvalidConfig("invalid TVLA trace matrix"));
    }
    let samples = fixed[0].len();
    let mut max_abs_t = 0.0f64;
    for sample in 0..samples {
        let stats = |traces: &[Vec<f64>]| {
            let count = traces.len() as f64;
            let mean = traces.iter().map(|trace| trace[sample]).sum::<f64>() / count;
            let variance = traces
                .iter()
                .map(|trace| (trace[sample] - mean).powi(2))
                .sum::<f64>()
                / (count - 1.0);
            (mean, variance, count)
        };
        let (fixed_mean, fixed_variance, fixed_count) = stats(fixed);
        let (random_mean, random_variance, random_count) = stats(random);
        let denominator = (fixed_variance / fixed_count + random_variance / random_count).sqrt();
        let t = if denominator == 0.0 {
            if fixed_mean == random_mean {
                0.0
            } else {
                f64::INFINITY
            }
        } else {
            (fixed_mean - random_mean) / denominator
        };
        max_abs_t = max_abs_t.max(t.abs());
    }
    Ok(TvlaResult {
        max_abs_t,
        threshold: 4.5,
        passed: max_abs_t <= 4.5,
        traces_per_class: fixed.len().min(random.len()),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityCase {
    pub id: String,
    pub passed: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScaleMeasurement {
    pub members: usize,
    pub pairwise_edges: usize,
    pub median_ns: u128,
    pub p95_ns: u128,
    pub worst_ns: u128,
    pub aggregate_correct: bool,
    pub estimated_pairwise_seed_bytes: usize,
    /// Threshold used for the size model: `floor(2n/3) + 1`.
    pub threshold: usize,
    /// Colluding sensors tolerated in addition to the gateway.
    pub collusion_bound: usize,
    /// Per sensor, per epoch: share deal sent to the aggregator.
    pub share_deal_bytes: usize,
    /// Per sensor, per epoch: sealed shares relayed to the sensor.
    pub share_delivery_bytes: usize,
    /// Per survivor, per epoch: roster echoes to the other survivors.
    pub roster_echo_bytes: usize,
    /// Per survivor, per epoch: shares released for unmasking.
    pub unmask_release_bytes: usize,
    /// Per sensor, per epoch, every sensor present, four dimensions: link
    /// frames the sensor sends for its deal, masked input, echoes and
    /// release.
    pub epoch_uplink_frames: usize,
    /// Bytes on the air for those frames: objects plus 33 bytes per frame.
    pub epoch_uplink_air_bytes: usize,
    /// Link frames the sensor receives: advertisement, share deliveries,
    /// signed roster and relayed echoes.
    pub epoch_downlink_frames: usize,
    pub epoch_downlink_air_bytes: usize,
}

/// Static memory one sensor needs for the aggregation rounds in the
/// allocation-free core, from `size_of` on this host. It bounds the
/// structures; it is not a measurement on a microcontroller.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreMemoryMeasurement {
    pub members: usize,
    /// Round state machine, link state and the downlink reassembly buffer.
    pub driver_bytes: usize,
    /// Pairwise roots of the other members.
    pub root_table_bytes: usize,
    /// Buffer for the largest object the sensor sends, its share deal.
    pub reply_buffer_bytes: usize,
    /// One radio frame in each direction.
    pub radio_frame_bytes: usize,
    pub total_bytes: usize,
    /// Mask-key establishment, once per generation: the state machine.
    pub key_setup_state_bytes: usize,
    /// The bundle of the lowest-numbered sensor, which encapsulates to
    /// every other member; the largest object of establishment.
    pub key_setup_bundle_bytes: usize,
    /// The largest delivery a sensor receives, and one advertisement.
    pub key_setup_delivery_bytes: usize,
    pub key_setup_advert_bytes: usize,
    pub key_setup_total_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LossMeasurement {
    pub packet_loss_percent: u8,
    pub retransmission_budget: u8,
    pub modeled_delivery_bps: u16,
    pub liveness_expected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireMeasurement {
    pub json_bytes: usize,
    pub canonical_cbor_bytes: usize,
    pub coap_bytes: usize,
    pub protected_object_bytes: usize,
    pub reduction_bps: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhysicalEvidence {
    pub cortex_m4_cycles: Option<u64>,
    pub cortex_m33_cycles: Option<u64>,
    pub stack_bytes: Option<u32>,
    pub flash_bytes: Option<u32>,
    pub energy_microjoules: Option<u64>,
    pub tvla_max_abs_t: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResearchBenchmarkReport {
    pub profile: String,
    pub generated_at_ms: u128,
    pub host_reference: bool,
    pub crypto_transaction_ms: u128,
    pub crypto_witnesses: usize,
    pub security_cases: Vec<SecurityCase>,
    pub scale: Vec<ScaleMeasurement>,
    pub core_memory: Vec<CoreMemoryMeasurement>,
    pub packet_loss: Vec<LossMeasurement>,
    pub wire: WireMeasurement,
    pub adaptive_policy: AdaptivePolicy,
    pub fixed_policy_energy_units: u32,
    pub physical: PhysicalEvidence,
    pub limitations: Vec<String>,
}

#[derive(Clone)]
struct BenchmarkSigner {
    key: Seed,
}

impl AttestationSigner for BenchmarkSigner {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        hash(&[b"GarudaNet/benchmark-signature/v1", &self.key, message]).to_vec()
    }
}

impl AttestationVerifier for BenchmarkSigner {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.sign(message) == signature
    }
}

fn percentile(sorted: &[u128], numerator: usize, denominator: usize) -> u128 {
    sorted[(sorted.len() - 1) * numerator / denominator]
}

/// Fresh random pairwise roots for an in-process cluster. The benchmark
/// measures aggregation arithmetic and protocol logic; the ML-KEM
/// establishment of these roots is exercised and measured in `mask_keys`
/// and in the gateway demonstration.
fn random_roots(members: usize) -> Result<Vec<PairwiseRoots>> {
    let mut edge_roots: BTreeMap<(NodeId, NodeId), Seed> = BTreeMap::new();
    for left in 1..=members as NodeId {
        for right in (left + 1)..=members as NodeId {
            let mut root = [0u8; 32];
            os_random(&mut root)?;
            edge_roots.insert((left, right), root);
        }
    }
    let roots = (1..=members as NodeId)
        .map(|id| {
            let roots = (1..=members as NodeId)
                .filter(|peer| *peer != id)
                .map(|peer| (peer, edge_roots[&(id.min(peer), id.max(peer))]))
                .collect();
            PairwiseRoots::new(1, 1, id, roots)
        })
        .collect();
    edge_roots.values_mut().for_each(Seed::zeroize);
    roots
}

fn random_cluster(members: usize, threshold: usize) -> Result<Vec<SecAggNode>> {
    random_roots(members)?
        .into_iter()
        .map(|roots| SecAggNode::new(roots, threshold))
        .collect()
}

struct BenchmarkEpoch {
    aggregator: Aggregator,
    roster: SurvivorRoster,
    releases: Vec<UnmaskRelease>,
    expected: Reading,
}

/// Runs one epoch up to, but not including, share acceptance. `lost` inputs
/// never reach the aggregator.
fn benchmark_epoch(
    nodes: &mut [SecAggNode],
    aggregator: &mut Aggregator,
    epoch: Epoch,
    lost: &BTreeSet<NodeId>,
    signer: &BenchmarkSigner,
) -> Result<(SurvivorRoster, Vec<UnmaskRelease>, Reading)> {
    let mut rng = OsEntropy;
    aggregator.advertise(epoch)?;
    for node in nodes.iter_mut() {
        let deal = node.deal(epoch, &mut rng)?;
        aggregator.accept_deal(ShareDeal::decode(&deal.encode()?)?)?;
    }
    let participants = aggregator.close_dealing()?;
    let mut expected = vec![0u32; 1];
    for node in nodes.iter_mut() {
        for delivery in aggregator.deliveries_for(node.id())? {
            node.receive_share(&ShareDelivery::decode(&delivery.encode()?)?)?;
        }
        let reading = [u32::from(node.id()) * 3 + epoch];
        let submission = node.mask(&participants, &reading)?;
        if !lost.contains(&node.id()) {
            aggregator.submit(submission)?;
            expected[0] += reading[0];
        }
    }
    let roster = aggregator.freeze_roster(signer)?.roster.clone();
    let mut echoes: Vec<RosterEcho> = Vec::new();
    for node in nodes.iter_mut() {
        if roster.survivors.contains(&node.id()) {
            echoes.extend(node.echo(&roster)?);
        }
    }
    let mut releases = Vec::new();
    for node in nodes.iter_mut() {
        if roster.survivors.contains(&node.id()) {
            releases.push(node.release(&roster, &echoes)?);
        }
    }
    Ok((roster, releases, expected))
}

fn prepared_epoch(members: usize, threshold: usize, lost: &[NodeId]) -> Result<BenchmarkEpoch> {
    let signer = BenchmarkSigner { key: [0x42; 32] };
    let mut nodes = random_cluster(members, threshold)?;
    let mut aggregator = Aggregator::new(1, 1, 1..=members as NodeId, threshold, 1, [0; 32])?;
    let lost = lost.iter().copied().collect();
    let (roster, releases, expected) =
        benchmark_epoch(&mut nodes, &mut aggregator, 1, &lost, &signer)?;
    Ok(BenchmarkEpoch {
        aggregator,
        roster,
        releases,
        expected,
    })
}

/// A release with one flipped share bit is rejected and attributed, and the
/// epoch still completes exactly from the remaining honest holders.
fn forged_share_case() -> Result<bool> {
    let signer = BenchmarkSigner { key: [0x42; 32] };
    let mut epoch = prepared_epoch(5, 3, &[5])?;
    let mut rejected = false;
    for (index, mut release) in epoch.releases.into_iter().enumerate() {
        if index == 1 {
            if let Some(share) = release.recovery_shares.get_mut(&5) {
                share.value[0] ^= 1;
            }
            rejected = epoch.aggregator.accept_release(release) == Err(Error::InvalidShare);
        } else {
            epoch.aggregator.accept_release(release)?;
        }
    }
    let attributed = epoch
        .aggregator
        .share_faults()
        .iter()
        .any(|fault| fault.holder == 2 && fault.dealer == 5);
    let (attestation, _) = epoch.aggregator.finalize(&signer)?;
    Ok(rejected
        && attributed
        && attestation.aggregate == epoch.expected
        && epoch.roster.dropouts().contains(&5))
}

/// A sensor refuses to echo a second roster for one epoch, and no split of
/// the roster lets an equivocating aggregator gather a release quorum for
/// two rosters or collect both secrets of one sensor.
fn roster_equivocation_case() -> Result<bool> {
    let signer = BenchmarkSigner { key: [0x42; 32] };
    let mut safe = true;
    for split in 0..=4usize {
        let mut nodes = random_cluster(5, 3)?;
        let mut rng = OsEntropy;
        let mut aggregator = Aggregator::new(1, 1, 1..=5, 3, 1, [0; 32])?;
        aggregator.advertise(1)?;
        for node in nodes.iter_mut() {
            aggregator.accept_deal(node.deal(1, &mut rng)?)?;
        }
        let participants = aggregator.close_dealing()?;
        for node in nodes.iter_mut() {
            for delivery in aggregator.deliveries_for(node.id())? {
                node.receive_share(&delivery)?;
            }
            aggregator.submit(node.mask(&participants, &[7])?)?;
        }
        let roster_a = aggregator.freeze_roster(&signer)?.roster.clone();
        let mut roster_b = roster_a.clone();
        roster_b.survivors.remove(&5);
        let mut echoes_a = Vec::new();
        let mut echoes_b = Vec::new();
        for (index, node) in nodes.iter_mut().enumerate() {
            if index < split {
                echoes_b.extend(node.echo(&roster_b)?);
                safe &= node.echo(&roster_a) == Err(Error::Equivocation);
            } else {
                echoes_a.extend(node.echo(&roster_a)?);
            }
        }
        let mut released = [0usize; 2];
        let mut self_mask = 0;
        let mut recovery = 0;
        for (index, node) in nodes.iter_mut().enumerate() {
            let outcome = if index < split {
                node.release(&roster_b, &echoes_b)
            } else {
                node.release(&roster_a, &echoes_a)
            };
            if let Ok(release) = outcome {
                released[usize::from(index < split)] += 1;
                self_mask += usize::from(release.self_mask_shares.contains_key(&5));
                recovery += usize::from(release.recovery_shares.contains_key(&5));
            }
        }
        safe &= released[0] == 0 || released[1] == 0;
        safe &= self_mask < 3 || recovery < 3;
    }
    Ok(safe)
}

/// A sensor that drops in one epoch and returns in the next is masked by
/// pairwise seeds the aggregator did not recover.
fn epoch_scoped_recovery_case() -> Result<bool> {
    let signer = BenchmarkSigner { key: [0x42; 32] };
    let mut nodes = random_cluster(4, 3)?;
    let mut aggregator = Aggregator::new(1, 1, 1..=4, 3, 1, [0; 32])?;
    let mut hints = Vec::new();
    let mut aggregates = Vec::new();
    for (epoch, lost) in [(1, vec![4]), (2, vec![])] {
        let lost = lost.into_iter().collect();
        let (_, releases, expected) =
            benchmark_epoch(&mut nodes, &mut aggregator, epoch, &lost, &signer)?;
        let recovery_shares: usize = releases
            .iter()
            .map(|release| release.recovery_shares.len())
            .sum();
        for release in releases {
            aggregator.accept_release(release)?;
        }
        let (attestation, _) = aggregator.finalize(&signer)?;
        aggregates.push(attestation.aggregate == expected);
        hints.push(recovery_shares);
    }
    // Epoch 1 released recovery shares for the dropout; epoch 2 released
    // none, so nothing about the returned sensor's pairwise seeds was shown.
    Ok(aggregates == [true, true] && hints[0] == 3 && hints[1] == 0)
}

fn scale_measurement(members: usize) -> Result<ScaleMeasurement> {
    let node_ids: Vec<NodeId> = (1..=members as NodeId).collect();
    let participants: BTreeSet<NodeId> = node_ids.iter().copied().collect();
    let random_seed = || -> Result<Seed> {
        let mut seed = [0u8; 32];
        os_random(&mut seed)?;
        Ok(seed)
    };
    let mut self_seeds: BTreeMap<NodeId, Seed> = BTreeMap::new();
    let mut pair_seeds: Vec<BTreeMap<NodeId, Seed>> = vec![BTreeMap::new(); members];
    for left in 0..members {
        self_seeds.insert(node_ids[left], random_seed()?);
        for right in (left + 1)..members {
            let edge_seed = random_seed()?;
            pair_seeds[left].insert(node_ids[right], edge_seed);
            pair_seeds[right].insert(node_ids[left], edge_seed);
        }
    }
    let readings: Vec<Reading> = (0..members)
        .map(|index| vec![index as u32 + 1, 2, 3, 4])
        .collect();
    let expected = vec![
        (members * (members + 1) / 2) as u32,
        (members * 2) as u32,
        (members * 3) as u32,
        (members * 4) as u32,
    ];
    let mut samples = Vec::with_capacity(20);
    let mut aggregate_correct = true;
    for _ in 0..20 {
        let started = Instant::now();
        let submissions: Vec<_> = node_ids
            .iter()
            .enumerate()
            .map(|(index, id)| {
                mask_reading(
                    *id,
                    7,
                    &readings[index],
                    &self_seeds[id],
                    &pair_seeds[index],
                )
            })
            .collect();
        let aggregate = unmask(
            7,
            &participants,
            &submissions,
            4,
            &self_seeds,
            &BTreeMap::new(),
        )?;
        samples.push(started.elapsed().as_nanos());
        aggregate_correct &= aggregate == expected;
    }
    samples.sort_unstable();
    let threshold = members * 2 / 3 + 1;
    // Objects of one epoch with every sensor present, four dimensions and
    // an ML-DSA-65 roster signature, as they cross the framed link.
    let echoes = (members - 1) * RosterEcho::ENCODED_BYTES;
    let uplink = [
        ShareDeal::encoded_len(members),
        Submission::encoded_len(4),
        echoes,
        UnmaskRelease::encoded_len(members),
    ];
    let downlink = [
        10,
        share_deliveries_len(members),
        SurvivorRoster::ENCODED_BYTES + 2 + 3_309,
        echoes,
    ];
    Ok(ScaleMeasurement {
        members,
        pairwise_edges: members * (members - 1) / 2,
        median_ns: percentile(&samples, 1, 2),
        p95_ns: percentile(&samples, 95, 100),
        worst_ns: *samples.last().unwrap(),
        aggregate_correct,
        estimated_pairwise_seed_bytes: members * (members - 1) / 2 * 32,
        threshold,
        collusion_bound: collusion_bound(members, threshold),
        share_deal_bytes: ShareDeal::encoded_len(members),
        share_delivery_bytes: (members - 1) * ShareDelivery::ENCODED_BYTES,
        roster_echo_bytes: (members - 1) * RosterEcho::ENCODED_BYTES,
        unmask_release_bytes: UnmaskRelease::encoded_len(members),
        epoch_uplink_frames: uplink.iter().copied().map(fragment_count).sum(),
        epoch_uplink_air_bytes: uplink.iter().copied().map(framed_len).sum(),
        epoch_downlink_frames: downlink.iter().copied().map(fragment_count).sum(),
        epoch_downlink_air_bytes: downlink.iter().copied().map(framed_len).sum(),
    })
}

fn core_memory() -> Vec<CoreMemoryMeasurement> {
    macro_rules! profile {
        ($members:literal) => {{
            const DOWN: usize = garudanet_core::max_downlink_object_len($members);
            let driver_bytes = std::mem::size_of::<garudanet_core::SensorRounds<$members, DOWN>>();
            let root_table_bytes = std::mem::size_of::<garudanet_core::RootTable<$members>>();
            let reply_buffer_bytes = garudanet_core::max_uplink_object_len($members);
            let radio_frame_bytes = 2 * std::mem::size_of::<garudanet_core::RadioFrame>();
            let key_setup_state_bytes =
                std::mem::size_of::<garudanet_core::SensorMaskKeys<$members>>();
            let key_setup_bundle_bytes = garudanet_core::mask_key_bundle_len($members - 1);
            let key_setup_delivery_bytes = garudanet_core::mask_key_delivery_len($members - 1);
            let key_setup_advert_bytes = garudanet_core::MASK_KEY_ADVERT_BYTES;
            CoreMemoryMeasurement {
                members: $members,
                driver_bytes,
                root_table_bytes,
                reply_buffer_bytes,
                radio_frame_bytes,
                total_bytes: driver_bytes
                    + root_table_bytes
                    + reply_buffer_bytes
                    + radio_frame_bytes,
                key_setup_state_bytes,
                key_setup_bundle_bytes,
                key_setup_delivery_bytes,
                key_setup_advert_bytes,
                key_setup_total_bytes: key_setup_state_bytes
                    + key_setup_bundle_bytes
                    + key_setup_delivery_bytes
                    + key_setup_advert_bytes,
            }
        }};
    }
    vec![profile!(16), profile!(32), profile!(64)]
}

const FRAMED_GATEWAY: NodeId = 100;
const FRAMED_UPLINK: garudanet_core::KeyHandle = 1;
const FRAMED_DOWNLINK: garudanet_core::KeyHandle = 2;
const FRAMED_CORE_DOWN: usize = garudanet_core::max_downlink_object_len(8);

fn core_fault(error: garudanet_core::Error) -> Error {
    match error {
        garudanet_core::Error::Replay => Error::Replay,
        garudanet_core::Error::Authentication => Error::Authentication,
        garudanet_core::Error::Equivocation => Error::Equivocation,
        garudanet_core::Error::InvalidShare => Error::InvalidShare,
        garudanet_core::Error::Roster => Error::RosterMismatch,
        _ => Error::InvalidState,
    }
}

/// Host stand-in for the protected link-key store of a core sensor.
struct BenchmarkStore {
    keys: BTreeMap<garudanet_core::KeyHandle, AeadKey>,
}

impl garudanet_core::ProtectedKeyStore for BenchmarkStore {
    fn seal(
        &mut self,
        key: garudanet_core::KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> garudanet_core::Result<usize> {
        let key = self
            .keys
            .get(&key)
            .ok_or(garudanet_core::Error::Authentication)?;
        let sealed =
            seal(key, nonce, aad, plaintext).map_err(|_| garudanet_core::Error::Authentication)?;
        output
            .get_mut(..sealed.len())
            .ok_or(garudanet_core::Error::Capacity)?
            .copy_from_slice(&sealed);
        Ok(sealed.len())
    }

    fn open(
        &mut self,
        key: garudanet_core::KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> garudanet_core::Result<usize> {
        let key = self
            .keys
            .get(&key)
            .ok_or(garudanet_core::Error::Authentication)?;
        let opened =
            open(key, nonce, aad, ciphertext).map_err(|_| garudanet_core::Error::Authentication)?;
        output
            .get_mut(..opened.len())
            .ok_or(garudanet_core::Error::Capacity)?
            .copy_from_slice(&opened);
        Ok(opened.len())
    }

    fn erase(&mut self, key: garudanet_core::KeyHandle) -> garudanet_core::Result<()> {
        self.keys.remove(&key);
        Ok(())
    }

    fn is_erased(&self, key: garudanet_core::KeyHandle) -> garudanet_core::Result<bool> {
        Ok(!self.keys.contains_key(&key))
    }
}

impl garudanet_core::JoinSignatures for BenchmarkSigner {
    fn verify(
        &mut self,
        _key: &[u8],
        message: &[&[u8]],
        signature: &[u8],
    ) -> garudanet_core::Result<()> {
        if AttestationVerifier::verify(self, &message.concat(), signature) {
            Ok(())
        } else {
            Err(garudanet_core::Error::Authentication)
        }
    }

    fn sign(&mut self, _message: &[&[u8]], _output: &mut [u8]) -> garudanet_core::Result<usize> {
        Err(garudanet_core::Error::InvalidState)
    }
}

/// Entropy for both crates. `Fixed` replays one byte stream so that a host
/// sensor and a core sensor can be compared; `Os` is the system source.
enum BenchmarkEntropy {
    Os,
    Fixed { seed: Seed, counter: u64 },
}

impl BenchmarkEntropy {
    fn draw(&mut self, output: &mut [u8]) -> Result<()> {
        match self {
            Self::Os => os_random(output),
            Self::Fixed { seed, counter } => {
                xof(&[seed.as_slice(), &counter.to_le_bytes()], output);
                *counter += 1;
                Ok(())
            }
        }
    }
}

impl Entropy for BenchmarkEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<()> {
        self.draw(output)
    }
}

impl garudanet_core::Entropy for BenchmarkEntropy {
    fn fill(&mut self, output: &mut [u8]) -> garudanet_core::Result<()> {
        self.draw(output)
            .map_err(|_| garudanet_core::Error::EntropyHealth)
    }
}

/// A sensor of the embedded core with host stand-ins for its services.
struct CoreBenchSensor {
    rounds: garudanet_core::SensorRounds<8, FRAMED_CORE_DOWN>,
    store: BenchmarkStore,
    roots: garudanet_core::RootTable<8>,
    signatures: BenchmarkSigner,
    entropy: BenchmarkEntropy,
    monotonic: BenchmarkCounter,
    reply: Vec<u8>,
}

/// Host stand-in for the epoch counter that survives a reset.
struct BenchmarkCounter(Epoch);

impl garudanet_core::MonotonicStorage for BenchmarkCounter {
    fn epoch(&self) -> garudanet_core::Result<u32> {
        Ok(self.0)
    }

    fn advance_epoch(&mut self, epoch: u32) -> garudanet_core::Result<()> {
        if epoch <= self.0 {
            return Err(garudanet_core::Error::Replay);
        }
        self.0 = epoch;
        Ok(())
    }

    fn firmware_floor(&self) -> garudanet_core::Result<u32> {
        Ok(0)
    }

    fn configuration_floor(&self) -> garudanet_core::Result<u32> {
        Ok(0)
    }
}

enum FramedSensor {
    Host(Box<SensorRounds>),
    Core(Box<CoreBenchSensor>),
}

type FramedAnswer = (NodeId, ObjectKind, Vec<u8>);

/// A cluster whose aggregation objects all travel in link frames. Sensors
/// named in `core` run the allocation-free core; the rest run the host
/// sensor. The gateway is the host gateway in both cases.
struct FramedCluster {
    gateway: GatewayRounds,
    gateway_epoch: VolatileEpoch,
    sensors: Vec<FramedSensor>,
    /// Epoch counters of the host sensors, by index.
    host_epochs: Vec<VolatileEpoch>,
    signer: BenchmarkSigner,
    readings: Vec<Reading>,
}

fn framed_keys(sensor: NodeId) -> SessionKeys {
    let material = hash(&[b"GarudaNet/benchmark-link/v1", &sensor.to_le_bytes()]);
    let mut keys = SessionKeys {
        uplink: [0; 16],
        downlink: [0; 16],
    };
    keys.uplink.copy_from_slice(&material[..16]);
    keys.downlink.copy_from_slice(&material[16..]);
    keys
}

impl FramedCluster {
    fn new(members: usize, threshold: usize, core: &[NodeId]) -> Result<Self> {
        let signer = BenchmarkSigner { key: [0x42; 32] };
        let aggregator = Aggregator::new(1, 1, 1..=members as NodeId, threshold, 2, [0; 32])?;
        let mut sensors = Vec::with_capacity(members);
        for roots in random_roots(members)? {
            let id = roots.node();
            let keys = framed_keys(id);
            if !core.contains(&id) {
                sensors.push(FramedSensor::Host(Box::new(SensorRounds::new(
                    SecAggNode::new(roots, threshold)?,
                    1,
                    FRAMED_GATEWAY,
                    keys,
                ))));
                continue;
            }
            let mut table = garudanet_core::RootTable::new(1, 1, id).map_err(core_fault)?;
            roots.install_into(&mut table)?;
            let secagg =
                garudanet_core::SensorSecAgg::new(&table, threshold as u8).map_err(core_fault)?;
            sensors.push(FramedSensor::Core(Box::new(CoreBenchSensor {
                rounds: garudanet_core::SensorRounds::new(
                    secagg,
                    1,
                    FRAMED_GATEWAY,
                    garudanet_core::LinkKeyHandles {
                        uplink: FRAMED_UPLINK,
                        downlink: FRAMED_DOWNLINK,
                    },
                ),
                store: BenchmarkStore {
                    keys: BTreeMap::from([
                        (FRAMED_UPLINK, keys.uplink),
                        (FRAMED_DOWNLINK, keys.downlink),
                    ]),
                },
                roots: table,
                signatures: signer.clone(),
                entropy: BenchmarkEntropy::Os,
                monotonic: BenchmarkCounter(0),
                reply: vec![0; garudanet_core::max_uplink_object_len(members)],
            })));
        }
        Ok(Self {
            gateway: GatewayRounds::new(
                aggregator,
                FRAMED_GATEWAY,
                (1..=members as NodeId).map(|id| (id, framed_keys(id))),
            ),
            gateway_epoch: VolatileEpoch::default(),
            sensors,
            host_epochs: vec![VolatileEpoch::default(); members],
            signer,
            readings: (1..=members as u32).map(|id| vec![id, 100 + id]).collect(),
        })
    }

    /// Delivers downlink frames and collects each sensor's answer object.
    fn deliver(&mut self, down: Downlink) -> Result<Vec<FramedAnswer>> {
        let mut answers = Vec::new();
        for (id, frames) in down {
            let index = usize::from(id) - 1;
            let reading = &self.readings[index];
            for frame in &frames {
                let answer = match &mut self.sensors[index] {
                    FramedSensor::Host(sensor) => sensor.on_frame(
                        frame,
                        reading,
                        &mut OsEntropy,
                        &self.signer,
                        &mut self.host_epochs[index],
                    )?,
                    FramedSensor::Core(sensor) => {
                        let sensor = &mut **sensor;
                        let mut env = garudanet_core::RoundEnv {
                            store: &mut sensor.store,
                            roots: &mut sensor.roots,
                            signatures: &mut sensor.signatures,
                            entropy: &mut sensor.entropy,
                            monotonic: &mut sensor.monotonic,
                            gateway_key: &[],
                        };
                        match sensor
                            .rounds
                            .on_frame(&mut env, frame, reading, &mut sensor.reply)
                            .map_err(core_fault)?
                        {
                            Some((kind, len)) => Some((
                                ObjectKind::try_from(kind as u8)?,
                                sensor.reply[..len].to_vec(),
                            )),
                            None => None,
                        }
                    }
                };
                if let Some((kind, object)) = answer {
                    answers.push((id, kind, object));
                }
            }
        }
        Ok(answers)
    }

    /// Seals a sensor's answer into uplink frames.
    fn seal(&mut self, answer: &FramedAnswer) -> Result<Vec<Vec<u8>>> {
        let (id, kind, object) = answer;
        match &mut self.sensors[usize::from(*id) - 1] {
            FramedSensor::Host(sensor) => sensor.seal_object(*kind, object),
            FramedSensor::Core(sensor) => {
                let sensor = &mut **sensor;
                let kind = garudanet_core::ObjectKind::from_u8(*kind as u8).map_err(core_fault)?;
                (0..fragment_count(object.len()))
                    .map(|index| {
                        let mut frame = garudanet_core::RadioFrame::default();
                        sensor
                            .rounds
                            .seal_fragment(&mut sensor.store, kind, object, index, &mut frame)
                            .map_err(core_fault)?;
                        Ok(frame.as_slice().to_vec())
                    })
                    .collect()
            }
        }
    }

    fn exchange(&mut self, down: Downlink, silent: &BTreeSet<NodeId>) -> Result<()> {
        for answer in self.deliver(down)? {
            if silent.contains(&answer.0) {
                continue;
            }
            for frame in self.seal(&answer)? {
                self.gateway.on_frame(&frame)?;
            }
        }
        Ok(())
    }

    /// Runs one epoch and reports whether the attested aggregate is the
    /// sum of the readings of the sensors not in `lost`.
    fn epoch(&mut self, epoch: Epoch, lost: &BTreeSet<NodeId>) -> Result<bool> {
        let none = BTreeSet::new();
        let down = self.gateway.advertise(epoch, &mut self.gateway_epoch)?;
        self.exchange(down, &none)?;
        let down = self.gateway.close_dealing()?;
        self.exchange(down, lost)?;
        let down = self.gateway.freeze_roster(&self.signer)?;
        self.exchange(down, &none)?;
        let down = self.gateway.relay_echoes()?;
        self.exchange(down, &none)?;
        let (attestation, _) = self.gateway.finalize(&self.signer)?;
        let mut expected = vec![0u32; 2];
        for (index, reading) in self.readings.iter().enumerate() {
            if !lost.contains(&(index as NodeId + 1)) {
                for (total, value) in expected.iter_mut().zip(reading) {
                    *total += value;
                }
            }
        }
        Ok(
            attestation.aggregate == expected
                && self.gateway.aggregator().share_faults().is_empty(),
        )
    }
}

/// Every aggregation object travels in authenticated, fragmented frames:
/// an epoch with a dropout is exact, and a corrupted or repeated fragment
/// is refused without disturbing it.
fn framed_objects_case() -> Result<bool> {
    let mut cluster = FramedCluster::new(5, 3, &[])?;
    let mut sound = cluster.epoch(1, &BTreeSet::new())?;

    let down = cluster.gateway.advertise(2, &mut cluster.gateway_epoch)?;
    let answers = cluster.deliver(down)?;
    for (index, answer) in answers.iter().enumerate() {
        let frames = cluster.seal(answer)?;
        sound &= answer.1 == ObjectKind::ShareDeal && frames.len() > 1;
        if index == 0 {
            let mut tampered = frames[1].clone();
            tampered[20] ^= 1;
            sound &= cluster.gateway.on_frame(&tampered) == Err(Error::Authentication);
        }
        for frame in &frames {
            cluster.gateway.on_frame(frame)?;
        }
        sound &= cluster.gateway.on_frame(&frames[0]) == Err(Error::Replay);
    }
    let lost = BTreeSet::from([5]);
    let none = BTreeSet::new();
    let down = cluster.gateway.close_dealing()?;
    cluster.exchange(down, &lost)?;
    let down = cluster.gateway.freeze_roster(&cluster.signer)?;
    cluster.exchange(down, &none)?;
    let down = cluster.gateway.relay_echoes()?;
    cluster.exchange(down, &none)?;
    let (attestation, _) = cluster.gateway.finalize(&cluster.signer)?;
    sound &= attestation.aggregate == vec![1 + 2 + 3 + 4, 400 + 1 + 2 + 3 + 4];
    Ok(sound)
}

/// The gateway accepts a deal or a release only from the sensor whose link
/// key authenticated the frames that carried it.
fn object_origin_case() -> Result<bool> {
    let mut cluster = FramedCluster::new(5, 3, &[])?;
    let down = cluster.gateway.advertise(1, &mut cluster.gateway_epoch)?;
    let mut answers = cluster.deliver(down)?;
    // Sensor 2 presents its deal as sensor 1's.
    let mut forged = answers.remove(1);
    forged.2[0] = 1;
    let mut refused = false;
    for frame in cluster.seal(&forged)? {
        refused |= cluster.gateway.on_frame(&frame) == Err(Error::RosterMismatch);
    }
    // The genuine deals of the other sensors are still accepted.
    for answer in &answers {
        for frame in cluster.seal(answer)? {
            cluster.gateway.on_frame(&frame)?;
        }
    }
    Ok(refused && cluster.gateway.close_dealing().is_ok())
}

/// Sensors built from the allocation-free core take part in framed epochs
/// next to host sensors, drop out and return, and a core sensor's deal is
/// byte for byte the host sensor's under the same entropy.
fn embedded_core_rounds_case() -> Result<bool> {
    let mut cluster = FramedCluster::new(5, 3, &[1, 3])?;
    let mut sound = cluster.epoch(1, &BTreeSet::new())?;
    sound &= cluster.epoch(2, &BTreeSet::from([3, 4]))?;
    sound &= cluster.epoch(3, &BTreeSet::new())?;

    let mut roots = random_roots(4)?;
    let roots = roots.remove(1);
    let mut table = garudanet_core::RootTable::<8>::new(1, 1, roots.node()).map_err(core_fault)?;
    roots.install_into(&mut table)?;
    let mut core = garudanet_core::SensorSecAgg::<8>::new(&table, 3).map_err(core_fault)?;
    let mut host = SecAggNode::new(roots, 3)?;
    let fixed = || BenchmarkEntropy::Fixed {
        seed: [0x6b; 32],
        counter: 0,
    };
    let mut core_deal = vec![0u8; core.deal_len()];
    core.deal(9, &mut table, &mut fixed(), &mut core_deal)
        .map_err(core_fault)?;
    sound &= core_deal == host.deal(9, &mut fixed())?.encode()?;
    Ok(sound)
}

/// A dealer whose sealed share pairs no holder can open makes the epoch
/// fail closed. Every other participant reports it with its masked input,
/// the aggregator names it, and with the dealer quarantined the next epoch
/// is exact.
fn faulty_dealer_case() -> Result<bool> {
    let mut cluster = FramedCluster::new(5, 3, &[2])?;
    let none = BTreeSet::new();
    let down = cluster.gateway.advertise(1, &mut cluster.gateway_epoch)?;
    for mut answer in cluster.deliver(down)? {
        if answer.0 == 5 {
            for holder in 0..4 {
                answer.2[77 + 66 * 5 + 114 * holder + 10] ^= 1;
            }
        }
        for frame in cluster.seal(&answer)? {
            cluster.gateway.on_frame(&frame)?;
        }
    }
    let down = cluster.gateway.close_dealing()?;
    cluster.exchange(down, &none)?;
    let named = cluster.gateway.aggregator().suspect_dealers() == BTreeSet::from([5])
        && cluster.gateway.aggregator().deal_complaints().get(&5)
            == Some(&BTreeSet::from([1, 2, 3, 4]));
    let down = cluster.gateway.freeze_roster(&cluster.signer)?;
    cluster.exchange(down, &none)?;
    let down = cluster.gateway.relay_echoes()?;
    cluster.exchange(down, &none)?;
    let failed_closed = matches!(
        cluster.gateway.finalize(&cluster.signer),
        Err(Error::Threshold { .. })
    );
    cluster.gateway.aggregator_mut().abort_epoch();
    cluster.gateway.aggregator_mut().quarantine(5)?;

    let down = cluster.gateway.advertise(2, &mut cluster.gateway_epoch)?;
    let mut refused = false;
    for answer in cluster.deliver(down)? {
        for frame in cluster.seal(&answer)? {
            match cluster.gateway.on_frame(&frame) {
                Err(Error::Quarantined) if answer.0 == 5 => refused = true,
                other => {
                    other?;
                }
            }
        }
    }
    let down = cluster.gateway.close_dealing()?;
    cluster.exchange(down, &none)?;
    let down = cluster.gateway.freeze_roster(&cluster.signer)?;
    cluster.exchange(down, &none)?;
    let down = cluster.gateway.relay_echoes()?;
    cluster.exchange(down, &none)?;
    let (attestation, _) = cluster.gateway.finalize(&cluster.signer)?;
    Ok(named
        && failed_closed
        && refused
        && attestation.aggregate == vec![1 + 2 + 3 + 4, 400 + 1 + 2 + 3 + 4])
}

fn security_cases() -> Result<Vec<SecurityCase>> {
    let signer = BenchmarkSigner { key: [0x42; 32] };
    let masked_commitment = [0x33; 32];
    let proof = AttestedRangeProof::create(1, 7, &[10, 20], 0, 100, masked_commitment, &signer)?;
    let valid_range = proof.verify(1, 7, &masked_commitment, &signer).is_ok();
    let out_of_range =
        AttestedRangeProof::create(1, 7, &[101], 0, 100, masked_commitment, &signer).is_err();
    let mut corrupted_proof = proof.clone();
    corrupted_proof.signature[0] ^= 1;
    let corrupt_attestation = corrupted_proof
        .verify(1, 7, &masked_commitment, &signer)
        .is_err();
    let unauthenticated_telemetry = select_adaptive_policy(
        32,
        AuthenticatedTelemetry {
            battery_percent: 10,
            packet_loss_bps: 9_000,
            compromise_risk_bps: 0,
            congestion_bps: 0,
            authenticated: false,
        },
        SecurityFloor::default(),
    )
    .is_err();
    let mut ratchet = GroupRatchet::new(1, [0x11; 32]);
    let downgrade = ratchet
        .begin_recovery(
            2,
            0,
            &[0x22; 32],
            [0x44; 32],
            [1, 2, 3].into_iter().collect(),
            3,
        )
        .is_err();
    let old_key = ratchet.derive_node_key(1)?;
    ratchet.begin_recovery(
        2,
        REQUIRED_SUITE,
        &[0x22; 32],
        [0x44; 32],
        [1, 2, 3].into_iter().collect(),
        3,
    )?;
    ratchet.commit()?;
    let post_compromise_recovery = old_key != ratchet.derive_node_key(1)?;
    ratchet.revoke(5);
    let revocation = ratchet.derive_node_key(5).is_err();
    let state = UnifiedCryptoState {
        epoch: 1,
        active_generation: 1,
        pending_generation: None,
        replay: ReplaySnapshot {
            epoch: 1,
            highest_sequence: 10,
            bitmap: 0x3ff,
        },
        roster_digest: [1; 32],
        commitments_digest: [2; 32],
        firmware_version: 1,
        configuration_version: 1,
        journal_head: [3; 32],
        erased_through_generation: 0,
    };
    let staged = state.begin_rekey()?;
    let committed = staged.commit_rekey(2, [4; 32])?;
    // The hardware counter alone decides which state boots; the journal
    // phase says what a roll-forward still owes. Counter and journal are
    // separate writes, so every combination a crash can leave is covered.
    let recovered = |candidate: &UnifiedCryptoState, counter: Epoch, phase: CrashPhase| {
        recover_interrupted_transition(&state, candidate, counter, phase)
    };
    let boots = |result: Result<Recovered>, expected: &UnifiedCryptoState, owed: RecoveryStep| {
        result
            == Ok(Recovered {
                state: expected.clone(),
                owed,
            })
    };
    let torn = UnifiedCryptoState {
        epoch: 0,
        ..committed.clone()
    };
    let with_traffic = UnifiedCryptoState {
        replay: ReplaySnapshot {
            epoch: committed.epoch,
            highest_sequence: 4,
            bitmap: 0xf,
        },
        ..committed.clone()
    };
    // The counter still names the old epoch: the old state boots, beside a
    // torn candidate too, and whether or not the journal ran ahead.
    let stays = [
        CrashPhase::Prepared,
        CrashPhase::SlotWritten,
        CrashPhase::CounterAdvanced,
    ]
    .into_iter()
    .all(|phase| {
        boots(
            recovered(&committed, 1, phase),
            &state,
            RecoveryStep::Nothing,
        ) && boots(recovered(&torn, 1, phase), &state, RecoveryStep::Nothing)
    });
    // The counter names the new epoch: recovery rolls forward, also when
    // the crash fell between the counter write and the journal write.
    let rolls = [
        (CrashPhase::Prepared, RecoveryStep::EraseOldKeysThenCommit),
        (
            CrashPhase::SlotWritten,
            RecoveryStep::EraseOldKeysThenCommit,
        ),
        (
            CrashPhase::CounterAdvanced,
            RecoveryStep::EraseOldKeysThenCommit,
        ),
        (CrashPhase::KeysErased, RecoveryStep::Commit),
        (CrashPhase::Committed, RecoveryStep::Nothing),
    ]
    .into_iter()
    .all(|(phase, owed)| boots(recovered(&committed, 2, phase), &committed, owed))
        && boots(
            recovered(&with_traffic, 2, CrashPhase::Committed),
            &with_traffic,
            RecoveryStep::Nothing,
        );
    // What recovery refuses, each for its reason: old keys recorded as
    // erased under the old counter; a counter that names neither epoch; the
    // roles reversed; and candidates that are not the next generation with
    // no rekey pending and, before the commit, a fresh replay window.
    let skipped_generation = UnifiedCryptoState {
        active_generation: committed.active_generation + 1,
        erased_through_generation: committed.erased_through_generation + 1,
        ..committed.clone()
    };
    let rekey_pending = UnifiedCryptoState {
        pending_generation: Some(committed.active_generation + 1),
        ..committed.clone()
    };
    let refused = recovered(&committed, 1, CrashPhase::KeysErased) == Err(Error::InvalidState)
        && recovered(&committed, 1, CrashPhase::Committed) == Err(Error::InvalidState)
        && recovered(&committed, 3, CrashPhase::CounterAdvanced) == Err(Error::Replay)
        && recover_interrupted_transition(&committed, &state, 1, CrashPhase::CounterAdvanced)
            == Err(Error::Replay)
        && recovered(&torn, 2, CrashPhase::CounterAdvanced) == Err(Error::Replay)
        && recovered(&with_traffic, 2, CrashPhase::CounterAdvanced) == Err(Error::Replay)
        && recovered(&with_traffic, 2, CrashPhase::KeysErased) == Err(Error::Replay)
        && recovered(&skipped_generation, 2, CrashPhase::KeysErased) == Err(Error::Replay)
        && recovered(&rekey_pending, 2, CrashPhase::CounterAdvanced) == Err(Error::Replay)
        && recovered(&staged, 2, CrashPhase::SlotWritten) == Err(Error::Replay);
    let crash_consistency = stays && rolls && refused;
    let manifest = VectorManifest::build(&[1, 2, 3, 4], 8)?;
    let vector_consistency = manifest.0.verify(&manifest.1) == Ok(vec![1, 2, 3, 4]);
    let robust = coordinate_trimmed_mean(
        &[
            vec![10, 11],
            vec![11, 10],
            vec![9, 12],
            vec![10_000, 9_000],
            vec![10, 10],
        ],
        1,
    )? == vec![10, 11];
    Ok(vec![
        (
            "attested_range",
            valid_range,
            "valid private-range attestation accepted",
        ),
        (
            "out_of_range",
            out_of_range,
            "out-of-range sensor input rejected",
        ),
        (
            "corrupt_attestation",
            corrupt_attestation,
            "corrupted range attestation rejected",
        ),
        (
            "telemetry_auth",
            unauthenticated_telemetry,
            "forged adaptive-policy telemetry rejected",
        ),
        (
            "downgrade",
            downgrade,
            "non-normative crypto suite rejected",
        ),
        (
            "post_compromise",
            post_compromise_recovery,
            "fresh PQ secret changed every node key",
        ),
        (
            "revocation",
            revocation,
            "revoked node cannot derive an epoch key",
        ),
        (
            "crash_consistency",
            crash_consistency,
            "the counter alone decides: old state before the advance, roll forward after; none strands",
        ),
        (
            "vector_consistency",
            vector_consistency,
            "fragment manifest binds dimensions and full vector",
        ),
        (
            "byzantine_shard",
            robust,
            "coordinate trimming removed one extreme shard",
        ),
        (
            "forged_share",
            forged_share_case()?,
            "forged recovery share rejected, attributed, and survived",
        ),
        (
            "roster_equivocation",
            roster_equivocation_case()?,
            "no roster split yields two release quorums or both secrets",
        ),
        (
            "epoch_scoped_recovery",
            epoch_scoped_recovery_case()?,
            "returned dropout masked by seeds never released",
        ),
        (
            "framed_objects",
            framed_objects_case()?,
            "every round object in authenticated fragments; tamper and replay refused",
        ),
        (
            "object_origin",
            object_origin_case()?,
            "deal naming another sensor refused by the gateway",
        ),
        (
            "embedded_core_rounds",
            embedded_core_rounds_case()?,
            "core sensors aggregate with host sensors; deal bytes identical",
        ),
        (
            "faulty_dealer",
            faulty_dealer_case()?,
            "unopenable shares fail closed; dealer named, quarantined, next epoch exact",
        ),
    ]
    .into_iter()
    .map(|(id, passed, evidence)| SecurityCase {
        id: id.into(),
        passed,
        evidence: evidence.into(),
    })
    .collect())
}

pub fn run_research_benchmark() -> Result<ResearchBenchmarkReport> {
    let crypto_started = Instant::now();
    let crypto = run_five_node_gateway_demo()?;
    let crypto_transaction_ms = crypto_started.elapsed().as_millis();
    let envelope = CompactEnvelope {
        profile_version: 1,
        kind: 9,
        node: 1,
        epoch: 7,
        sequence: 42,
        payload: reading_bytes(&[21, 55, 19, 48]),
    };
    let canonical = envelope.encode_canonical();
    let coap = CoapDatagram {
        message_id: 7,
        token: [1, 2, 3, 4],
        object: canonical.clone(),
    }
    .encode();
    let protected = ProtectedObject::seal(&envelope, &[0x55; 16])?;
    let protected_object_bytes = protected.ciphertext.len() + 6;
    let json_bytes = serde_json::to_vec(&envelope)
        .map_err(|_| Error::InvalidFrame)?
        .len();
    let reduction_bps = ((json_bytes.saturating_sub(canonical.len())) * 10_000 / json_bytes) as u16;
    let adaptive_policy = select_adaptive_policy(
        32,
        AuthenticatedTelemetry {
            battery_percent: 22,
            packet_loss_bps: 2_000,
            compromise_risk_bps: 5_000,
            congestion_bps: 4_000,
            authenticated: true,
        },
        SecurityFloor::default(),
    )?;
    let packet_loss = [0u8, 5, 15, 30]
        .into_iter()
        .map(|loss| {
            let attempts = u32::from(adaptive_policy.retransmission_budget) + 1;
            let failure_bps =
                ((f64::from(loss) / 100.0).powi(attempts as i32) * 10_000.0).round() as u16;
            LossMeasurement {
                packet_loss_percent: loss,
                retransmission_budget: adaptive_policy.retransmission_budget,
                modeled_delivery_bps: 10_000u16.saturating_sub(failure_bps.min(10_000)),
                liveness_expected: failure_bps < 5_000,
            }
        })
        .collect();
    Ok(ResearchBenchmarkReport {
        profile: RESEARCH_PROFILE.into(),
        generated_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
        host_reference: true,
        crypto_transaction_ms,
        crypto_witnesses: crypto.witness_count,
        security_cases: security_cases()?,
        scale: [5usize, 16, 32, 64]
            .into_iter()
            .map(scale_measurement)
            .collect::<Result<_>>()?,
        core_memory: core_memory(),
        packet_loss,
        wire: WireMeasurement {
            json_bytes,
            canonical_cbor_bytes: canonical.len(),
            coap_bytes: coap.len(),
            protected_object_bytes,
            reduction_bps,
        },
        adaptive_policy,
        fixed_policy_energy_units: 420,
        physical: PhysicalEvidence {
            cortex_m4_cycles: None,
            cortex_m33_cycles: None,
            stack_bytes: None,
            flash_bytes: None,
            energy_microjoules: None,
            tvla_max_abs_t: None,
            status: "pending physical Cortex-M4/M33, RF, power and EM instrumentation".into(),
        },
        limitations: vec![
            "host timings are not Cortex-M cycle or energy measurements".into(),
            "packet-loss results are deterministic analytical models, not RF measurements".into(),
            "attested range proofs trust the secure sensor boundary and are not zero knowledge"
                .into(),
            "Tamarin and UC deliverables require separate proof-tool execution and academic review"
                .into(),
            "the secure-aggregation privacy proof is a written hybrid argument, not machine checked"
                .into(),
            "a malicious sensor can still bias the sum; inputs are range-attested, not proven"
                .into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_proof_and_fragment_manifest_fail_closed() {
        let signer = BenchmarkSigner { key: [7; 32] };
        let proof = AttestedRangeProof::create(1, 9, &[4, 5], 0, 10, [3; 32], &signer).unwrap();
        assert!(proof.verify(1, 9, &[3; 32], &signer).is_ok());
        assert!(AttestedRangeProof::create(1, 9, &[11], 0, 10, [3; 32], &signer).is_err());
        let (manifest, mut fragments) = VectorManifest::build(&[1, 2, 3, 4], 5).unwrap();
        assert_eq!(manifest.verify(&fragments).unwrap(), vec![1, 2, 3, 4]);
        fragments[0][0] ^= 1;
        assert_eq!(manifest.verify(&fragments), Err(Error::FragmentConflict));
    }

    #[test]
    fn ratchet_recovery_changes_keys_and_rejects_downgrade() {
        let mut ratchet = GroupRatchet::new(1, [1; 32]);
        let old = ratchet.derive_node_key(1).unwrap();
        assert_eq!(
            ratchet.begin_recovery(2, 0, &[2; 32], [3; 32], [1, 2, 3].into_iter().collect(), 3),
            Err(Error::Downgrade)
        );
        ratchet
            .begin_recovery(
                2,
                REQUIRED_SUITE,
                &[2; 32],
                [3; 32],
                [1, 2, 3].into_iter().collect(),
                3,
            )
            .unwrap();
        ratchet.commit().unwrap();
        assert_ne!(old, ratchet.derive_node_key(1).unwrap());
        assert_eq!(ratchet.epoch(), 2);
    }

    #[test]
    fn adaptive_policy_never_crosses_security_floor() {
        let floor = SecurityFloor::default();
        for battery in [1, 25, 50, 100] {
            for loss in [0, 1_500, 5_000, 10_000] {
                let policy = select_adaptive_policy(
                    32,
                    AuthenticatedTelemetry {
                        battery_percent: battery,
                        packet_loss_bps: loss,
                        compromise_risk_bps: 5_000,
                        congestion_bps: 5_000,
                        authenticated: true,
                    },
                    floor,
                )
                .unwrap();
                assert_eq!(policy.suite, REQUIRED_SUITE);
                assert!(policy.rekey_epochs <= floor.max_rekey_epochs);
                assert!(policy.redundancy >= floor.min_redundancy);
                assert!(2 * usize::from(policy.threshold) > 32);
            }
        }
    }

    #[test]
    fn compact_profile_is_canonical_and_protected() {
        let envelope = CompactEnvelope {
            profile_version: 1,
            kind: 9,
            node: 2,
            epoch: 7,
            sequence: 10,
            payload: vec![1, 2, 3],
        };
        let encoded = envelope.encode_canonical();
        assert_eq!(
            CompactEnvelope::decode_canonical(&encoded).unwrap(),
            envelope
        );
        assert_eq!(envelope.encode_canonical(), encoded);
        let key = [5; 16];
        let protected = ProtectedObject::seal(&envelope, &key).unwrap();
        assert_eq!(protected.open(7, &key).unwrap(), envelope);
        assert!(protected.open(8, &key).is_err());
    }

    #[test]
    fn tvla_detects_large_synthetic_leakage() {
        let fixed = vec![vec![0.0, 0.0]; 100];
        let random = vec![vec![0.0, 10.0]; 100];
        let result = welch_tvla(&fixed, &random).unwrap();
        assert!(!result.passed);
        assert!(result.max_abs_t.is_infinite());
    }

    #[test]
    fn research_benchmark_covers_required_scale_matrix() {
        let report = run_research_benchmark().unwrap();
        assert_eq!(report.crypto_witnesses, 5);
        assert_eq!(
            report
                .scale
                .iter()
                .map(|item| item.members)
                .collect::<Vec<_>>(),
            [5, 16, 32, 64]
        );
        assert!(report.security_cases.iter().all(|case| case.passed));
        assert_eq!(report.security_cases.len(), 17);
        assert!(report.scale.iter().all(|item| item.aggregate_correct));
        let normative = &report.scale[2];
        assert_eq!(
            (
                normative.epoch_uplink_frames,
                normative.epoch_uplink_air_bytes
            ),
            (120, 11_517)
        );
        assert_eq!(
            (
                normative.epoch_downlink_frames,
                normative.epoch_downlink_air_bytes
            ),
            (140, 13_431)
        );
        let memory = &report.core_memory[1];
        assert_eq!(memory.members, 32);
        assert_eq!(memory.reply_buffer_bytes, 5_723);
        assert!(memory.total_bytes < 16 * 1024);
        assert_eq!(memory.key_setup_bundle_bytes, 26_300);
        assert!(memory.key_setup_total_bytes < 40 * 1024);
        assert!(report.physical.cortex_m4_cycles.is_none());
    }
}
