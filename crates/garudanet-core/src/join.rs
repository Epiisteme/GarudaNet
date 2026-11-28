//! Allocation-free sensor side of the authenticated M1-M4 join.
//!
//! The host reference (`backend/src/pqc_join.rs`) works on heap-allocated
//! objects. This module performs the same join with fixed-capacity buffers
//! and borrowed views, so the whole exchange fits a sensor node:
//!
//! * [`ObjectBuffer`] reassembles a fragmented join object of up to
//!   [`MAX_JOIN_OBJECT_BYTES`] and checks its Ascon-Hash256 digest;
//! * [`JoinResponseView`] and [`CertificateView`] parse M2 in place;
//! * [`SensorJoin`] runs the state machine, with ML-KEM, ML-DSA and AEAD
//!   operations delegated to the protected key store and signature traits.
//!
//! Wire formats, labels, the transcript hash and the order of checks are
//! byte-for-byte those of the host. `backend/tests/core_join.rs` runs this
//! state machine against the host gateway to prove it.

use ascon_hash::{AsconHash256, Digest as _};

use crate::{
    DIGEST_BYTES, DOWNLINK, Digest, Error, FRAGMENT_BYTES, KeyHandle, LinkKeyHandles,
    ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_44_SIGNATURE_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES, ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES,
    NONCE_BYTES, ProtectedKemStore, Result, UPLINK, decapsulate_derive_and_erase,
    merkle::{COMMITMENT_LABEL, KEY_COMMITMENT_BYTES, KeyCommitment, MerkleAnchor},
};

pub const SUITE_ML_KEM_512_ML_DSA_44_ASCON: u8 = 0x01;
pub const ROLE_SENSOR: u8 = 1;
pub const ROLE_AGGREGATOR: u8 = 2;
pub const ROLE_GATEWAY: u8 = 3;

/// Fixed part of an encoded certificate: id, role, validity, two lengths.
pub const CERTIFICATE_OVERHEAD_BYTES: usize = 2 + 1 + 4 + 4 + 2 + 2;
/// Largest certificate: an ML-DSA-65 key signed by an ML-DSA-65 authority.
pub const MAX_CERTIFICATE_BYTES: usize =
    CERTIFICATE_OVERHEAD_BYTES + ML_DSA_65_PUBLIC_KEY_BYTES + ML_DSA_65_SIGNATURE_BYTES;
/// Sensor certificate: an ML-DSA-44 key signed by an ML-DSA-65 authority.
pub const SENSOR_CERTIFICATE_BYTES: usize =
    CERTIFICATE_OVERHEAD_BYTES + ML_DSA_44_PUBLIC_KEY_BYTES + ML_DSA_65_SIGNATURE_BYTES;
pub const JOIN_PARAMETERS_BYTES: usize = 13;
pub const AEAD_TAG_BYTES: usize = 16;
const FINISHED: &[u8] = b"EPICWSN-v1/finished";
const ROSTER_CONFIRMED: &[u8] = b"EPICWSN-v1/roster-confirmed";

/// M1: certificate, which may carry a key commitment, ephemeral ML-KEM
/// public key, nonce, suite.
pub const MAX_JOIN_REQUEST_BYTES: usize =
    4 + SENSOR_CERTIFICATE_BYTES + KEY_COMMITMENT_BYTES + 2 + ML_KEM_512_PUBLIC_KEY_BYTES + 32 + 1;
/// M2: ML-KEM ciphertext, gateway certificate, parameters, ML-DSA-65
/// transcript signature. This is the largest object a sensor must hold.
pub const MAX_JOIN_RESPONSE_BYTES: usize = 2
    + ML_KEM_512_CIPHERTEXT_BYTES
    + 4
    + MAX_CERTIFICATE_BYTES
    + JOIN_PARAMETERS_BYTES
    + 2
    + ML_DSA_65_SIGNATURE_BYTES;
/// M3: ML-DSA-44 confirmation signature and the sealed `finished` label.
pub const MAX_JOIN_CONFIRMATION_BYTES: usize =
    2 + ML_DSA_44_SIGNATURE_BYTES + 2 + FINISHED.len() + AEAD_TAG_BYTES;
/// M4: the sealed roster acknowledgement.
pub const JOIN_ROSTER_ACK_BYTES: usize = ROSTER_CONFIRMED.len() + AEAD_TAG_BYTES;
pub const MAX_JOIN_OBJECT_BYTES: usize = MAX_JOIN_RESPONSE_BYTES;
pub const MAX_JOIN_FRAGMENTS: usize = MAX_JOIN_OBJECT_BYTES.div_ceil(FRAGMENT_BYTES);

const BITMAP_WORDS: usize = 4;
/// Largest object any [`ObjectBuffer`] can track: 256 fragments.
pub const MAX_OBJECT_BUFFER_BYTES: usize = BITMAP_WORDS * 64 * FRAGMENT_BYTES;

const CERTIFICATE_LABEL: &[u8] = b"EPICWSN-v1/device-certificate";
const CERTIFICATE_DIGEST_LABEL: &[u8] = b"EPICWSN-v1/certificate-digest";
const REQUEST_LABEL: &[u8] = b"EPICWSN-v1/join-request";
const TRANSCRIPT_LABEL: &[u8] = b"EPICWSN-v1/join-transcript";
const CONFIRMATION_LABEL: &[u8] = b"EPICWSN-v1/join-confirmation";
const FRAGMENT_LABEL: &[u8] = b"fragment-object";

/// Ascon-Hash256 over the concatenation of `parts`, as on the host.
pub fn hash(parts: &[&[u8]]) -> Digest {
    let mut hasher = AsconHash256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Fixed-capacity reassembly buffer for one fragmented object of up to `N`
/// bytes. It accepts 64-byte fragments in any order, tolerates exact
/// duplicates, rejects conflicting ones, and releases the object only after
/// its Ascon-Hash256 digest matches the announced value. The rules are those
/// of the host `fragment::Reassembler`.
pub struct ObjectBuffer<const N: usize> {
    bytes: [u8; N],
    received: [u64; BITMAP_WORDS],
    object_id: u8,
    total: u16,
    expected: Digest,
    active: bool,
    /// False when every fragment was authenticated before it was pushed.
    check_digest: bool,
}

/// Buffer sized for the largest join object (M2).
pub type JoinObjectBuffer = ObjectBuffer<MAX_JOIN_OBJECT_BYTES>;

impl<const N: usize> Default for ObjectBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ObjectBuffer<N> {
    const CHECK: () = assert!(N > 0 && N <= MAX_OBJECT_BUFFER_BYTES && N <= u16::MAX as usize);

    pub const fn new() -> Self {
        let () = Self::CHECK;
        Self {
            bytes: [0; N],
            received: [0; BITMAP_WORDS],
            object_id: 0,
            total: 0,
            expected: [0; DIGEST_BYTES],
            active: false,
            check_digest: true,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    /// Starts reassembly of an object of `total` bytes with a known digest.
    pub fn begin(&mut self, object_id: u8, total: u16, expected: Digest) -> Result<()> {
        if total == 0 || usize::from(total) > N {
            return Err(Error::Capacity);
        }
        self.clear();
        self.object_id = object_id;
        self.total = total;
        self.expected = expected;
        self.active = true;
        self.check_digest = true;
        Ok(())
    }

    /// Starts reassembly of an object whose fragments the caller
    /// authenticates one by one before pushing them, as the framed link
    /// does with the link AEAD. No object digest is announced or checked:
    /// each fragment is already bound to its object, offset and length.
    pub fn begin_authenticated(&mut self, object_id: u8, total: u16) -> Result<()> {
        self.begin(object_id, total, [0; DIGEST_BYTES])?;
        self.check_digest = false;
        Ok(())
    }

    fn fragment_count(&self) -> usize {
        usize::from(self.total).div_ceil(FRAGMENT_BYTES)
    }

    fn is_set(&self, index: usize) -> bool {
        self.received[index / 64] & (1u64 << (index % 64)) != 0
    }

    /// Stores one fragment. `offset` and `total` are the values carried by
    /// the fragment itself.
    pub fn push(&mut self, object_id: u8, offset: u16, total: u16, bytes: &[u8]) -> Result<()> {
        if !self.active {
            return Err(Error::InvalidState);
        }
        let start = usize::from(offset);
        let end = start + bytes.len();
        if object_id != self.object_id
            || total != self.total
            || start % FRAGMENT_BYTES != 0
            || bytes.is_empty()
            || bytes.len() > FRAGMENT_BYTES
            || end > usize::from(self.total)
            // Every fragment but the last is full, so offsets cannot overlap.
            || (end < usize::from(self.total) && bytes.len() != FRAGMENT_BYTES)
        {
            return Err(Error::Fragment);
        }
        let index = start / FRAGMENT_BYTES;
        if self.is_set(index) {
            return if &self.bytes[start..end] == bytes {
                Ok(())
            } else {
                Err(Error::Fragment)
            };
        }
        self.bytes[start..end].copy_from_slice(bytes);
        self.received[index / 64] |= 1u64 << (index % 64);
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.active && (0..self.fragment_count()).all(|index| self.is_set(index))
    }

    /// Returns the object once every fragment has arrived and the digest
    /// matches. A wrong digest is an authentication failure.
    pub fn finish(&self) -> Result<&[u8]> {
        if !self.active {
            return Err(Error::InvalidState);
        }
        if !self.is_complete() {
            return Err(Error::Incomplete);
        }
        let object = &self.bytes[..usize::from(self.total)];
        if self.check_digest && hash(&[FRAGMENT_LABEL, object]) != self.expected {
            return Err(Error::Authentication);
        }
        Ok(object)
    }

    pub fn clear(&mut self) {
        self.bytes.fill(0);
        self.received = [0; BITMAP_WORDS];
        self.object_id = 0;
        self.total = 0;
        self.expected = [0; DIGEST_BYTES];
        self.active = false;
        self.check_digest = true;
    }
}

struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(len).ok_or(Error::Malformed)?;
        let bytes = self.input.get(self.offset..end).ok_or(Error::Malformed)?;
        self.offset = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn len16(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.offset
    }

    fn finish(self) -> Result<()> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// What a device was provisioned with to judge a certificate. It is
/// configuration, never negotiated: a device given an anchor accepts
/// inclusion proofs and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority<'a> {
    /// The provisioning authority's ML-DSA-65 verifying key. A certificate
    /// carries the authority's signature.
    MlDsa(&'a [u8]),
    /// The anchors of the batches the authority certified and this device
    /// accepts. A certificate carries its inclusion proof under one of
    /// them.
    Merkle(&'a [MerkleAnchor]),
}

/// ML-DSA operations a join needs. Implementations bind them to pqm4, a
/// secure element or TF-M. A message is passed as ordered parts whose
/// concatenation is signed, so no caller has to assemble it in RAM.
pub trait JoinSignatures {
    /// Verifies an ML-DSA signature. The parameter set follows from the key
    /// length: 1312 bytes for ML-DSA-44, 1952 bytes for ML-DSA-65.
    fn verify(&mut self, verifying_key: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<()>;

    /// Signs with this device's identity key, which never leaves the
    /// protected boundary. Returns the signature length.
    fn sign(&mut self, message: &[&[u8]], output: &mut [u8]) -> Result<usize>;
}

/// Borrowed view of an encoded device certificate. `pa_signature` is the
/// authority's evidence: an ML-DSA-65 signature or an inclusion proof,
/// according to the [`Authority`] the device holds. A sensor's certificate
/// may end with a commitment to its generation keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateView<'a> {
    pub device_id: u16,
    pub role: u8,
    pub valid_from: u32,
    pub valid_until: u32,
    pub verifying_key: &'a [u8],
    pub pa_signature: &'a [u8],
    pub key_commitment: Option<KeyCommitment>,
    /// The encoded commitment, or nothing.
    commitment_bytes: &'a [u8],
}

impl<'a> CertificateView<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        // The largest certificate, and a commitment if it is a sensor's.
        if input.len() > MAX_CERTIFICATE_BYTES + KEY_COMMITMENT_BYTES {
            return Err(Error::Capacity);
        }
        let mut reader = Reader::new(input);
        let mut certificate = Self {
            device_id: reader.u16()?,
            role: reader.u8()?,
            valid_from: reader.u32()?,
            valid_until: reader.u32()?,
            verifying_key: reader.len16()?,
            pa_signature: reader.len16()?,
            key_commitment: None,
            commitment_bytes: &[],
        };
        if !(ROLE_SENSOR..=ROLE_GATEWAY).contains(&certificate.role) {
            return Err(Error::Malformed);
        }
        if reader.remaining() != 0 {
            // Only a sensor advertises mask keys.
            if certificate.role != ROLE_SENSOR {
                return Err(Error::Malformed);
            }
            certificate.commitment_bytes = reader.take(KEY_COMMITMENT_BYTES)?;
            certificate.key_commitment = Some(KeyCommitment::parse(certificate.commitment_bytes)?);
        }
        reader.finish()?;
        Ok(certificate)
    }

    /// What the authority certified, as ordered parts: the label, the fixed
    /// fields, the key and, if there is one, the labelled commitment.
    fn certified_parts(&self, header: &'a [u8; 15]) -> [&'a [u8]; 5] {
        let label: &[u8] = if self.commitment_bytes.is_empty() {
            &[]
        } else {
            COMMITMENT_LABEL
        };
        [
            CERTIFICATE_LABEL,
            header,
            self.verifying_key,
            label,
            self.commitment_bytes,
        ]
    }

    /// The fixed-width fields the provisioning authority signs, in order.
    fn signed_header(&self) -> [u8; 15] {
        let mut out = [0u8; 15];
        out[..2].copy_from_slice(&self.device_id.to_le_bytes());
        out[2] = self.role;
        out[3..7].copy_from_slice(&self.valid_from.to_le_bytes());
        out[7..11].copy_from_slice(&self.valid_until.to_le_bytes());
        out[11..].copy_from_slice(&(self.verifying_key.len() as u32).to_le_bytes());
        out
    }

    /// Role, validity window and revocation: everything
    /// [`verify`](Self::verify) checks apart from the authority's evidence.
    /// It authenticates nothing. It is for a certificate whose certification
    /// was established another way: a device given every leaf of its
    /// cluster pushes each certificate's [`leaf`](Self::leaf), and the bare
    /// leaf of every device that is not a member, into a
    /// [`crate::SubtreeRoot`], requires the result to be the root of its
    /// cluster anchor, and applies this check to each certificate it takes
    /// into its roster. The host does the same in
    /// `PeerDirectory::verified_cluster`.
    pub fn check_policy(&self, expected_role: u8, epoch: u32, revoked: &[u16]) -> Result<()> {
        if self.role != expected_role
            || self.valid_from > epoch
            || epoch > self.valid_until
            || revoked.contains(&self.device_id)
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }

    /// The leaf of this certificate in a batch's tree: the leaf digest of
    /// what the authority certified.
    pub fn leaf(&self) -> Digest {
        let header = self.signed_header();
        crate::merkle_leaf(&self.certified_parts(&header))
    }

    /// What a pairwise key-establishment transcript holds for this
    /// certificate ([`crate::PeerDirectory::certificate_digest`]): a digest
    /// of what the authority certified, without the evidence.
    pub fn digest(&self) -> Digest {
        let header = self.signed_header();
        let parts = self.certified_parts(&header);
        hash(&[
            CERTIFICATE_DIGEST_LABEL,
            parts[0],
            parts[1],
            parts[2],
            parts[3],
            parts[4],
        ])
    }

    /// The anchor of the cluster this certificate belongs to, in a batch
    /// laid out by cluster: the aligned subtree of `cluster_height` that
    /// holds it. The certificate's proof under `anchor` is verified first.
    pub fn cluster_anchor(
        &self,
        anchor: &MerkleAnchor,
        cluster_height: u8,
    ) -> Result<MerkleAnchor> {
        let header = self.signed_header();
        anchor.cluster_anchor(
            &self.certified_parts(&header),
            self.pa_signature,
            cluster_height,
        )
    }

    /// Role, validity window, revocation and the authority's evidence, in
    /// the order the host applies them.
    pub fn verify(
        &self,
        expected_role: u8,
        epoch: u32,
        revoked: &[u16],
        authority: &Authority<'_>,
        signatures: &mut impl JoinSignatures,
    ) -> Result<()> {
        self.check_policy(expected_role, epoch, revoked)?;
        let header = self.signed_header();
        let certified = self.certified_parts(&header);
        match authority {
            Authority::MlDsa(key) => signatures
                .verify(key, &certified, self.pa_signature)
                .map_err(|_| Error::Authentication),
            Authority::Merkle(anchors) => {
                if anchors
                    .iter()
                    .any(|anchor| anchor.verify(&certified, self.pa_signature).is_ok())
                {
                    Ok(())
                } else {
                    Err(Error::Authentication)
                }
            }
        }
    }
}

/// Cluster and suite parameters carried in M2, validated as on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinParametersView {
    pub cluster_id: u8,
    pub members: u8,
    pub threshold: u8,
    pub dimensions: u8,
    pub epoch_seconds: u16,
    pub rekey_epochs: u32,
    pub max_quantized: u16,
    pub suite_id: u8,
}

impl JoinParametersView {
    pub fn parse(input: &[u8]) -> Result<Self> {
        if input.len() != JOIN_PARAMETERS_BYTES {
            return Err(Error::Malformed);
        }
        let parameters = Self {
            cluster_id: input[0],
            members: input[1],
            threshold: input[2],
            dimensions: input[3],
            epoch_seconds: u16::from_le_bytes([input[4], input[5]]),
            rekey_epochs: u32::from_le_bytes([input[6], input[7], input[8], input[9]]),
            max_quantized: u16::from_le_bytes([input[10], input[11]]),
            suite_id: input[12],
        };
        let valid = (16..=64).contains(&parameters.members)
            && parameters.threshold <= parameters.members
            && 2 * u16::from(parameters.threshold) > u16::from(parameters.members)
            && (1..=8).contains(&parameters.dimensions)
            && (30..=900).contains(&parameters.epoch_seconds)
            && parameters.rekey_epochs != 0
            && parameters.rekey_epochs <= u32::from(u16::MAX)
            && u64::from(parameters.members) * u64::from(parameters.max_quantized) < (1u64 << 32)
            && matches!(parameters.suite_id, 0x01 | 0x02);
        if valid {
            Ok(parameters)
        } else {
            Err(Error::InvalidConfiguration)
        }
    }
}

/// Borrowed view of M2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinResponseView<'a> {
    pub kem_ciphertext: &'a [u8; ML_KEM_512_CIPHERTEXT_BYTES],
    pub gateway_certificate: CertificateView<'a>,
    pub parameters_bytes: &'a [u8],
    pub parameters: JoinParametersView,
    pub transcript_signature: &'a [u8],
}

impl<'a> JoinResponseView<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        if input.len() > MAX_JOIN_RESPONSE_BYTES {
            return Err(Error::Capacity);
        }
        let mut reader = Reader::new(input);
        let kem_ciphertext = reader.len16()?.try_into().map_err(|_| Error::Malformed)?;
        let certificate_len = reader.u32()? as usize;
        let gateway_certificate = CertificateView::parse(reader.take(certificate_len)?)?;
        let parameters_bytes = reader.take(JOIN_PARAMETERS_BYTES)?;
        let parameters = JoinParametersView::parse(parameters_bytes)?;
        let transcript_signature = reader.len16()?;
        reader.finish()?;
        Ok(Self {
            kem_ciphertext,
            gateway_certificate,
            parameters_bytes,
            parameters,
            transcript_signature,
        })
    }
}

fn confirm_nonce(cluster: u8, sensor: u16, direction: u8) -> [u8; NONCE_BYTES] {
    // Join confirmation uses epoch 0, sequence 0 under freshly derived keys.
    let mut out = [0u8; NONCE_BYTES];
    out[0] = cluster;
    out[1..3].copy_from_slice(&sensor.to_le_bytes());
    out[3] = direction;
    out
}

/// What a sensor trusts when it judges a gateway: the current epoch, the
/// revocation list in force, and the provisioning authority's key or the
/// anchor of its batch.
#[derive(Debug, Clone, Copy)]
pub struct JoinTrust<'a> {
    pub epoch: u32,
    pub revoked: &'a [u16],
    pub authority: Authority<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinState {
    AwaitingResponse,
    AwaitingRosterAck,
    Established,
    Failed,
}

/// Sensor-side join state machine over fixed buffers and opaque key handles.
///
/// Static memory for one join is the M2 reassembly buffer
/// ([`MAX_JOIN_OBJECT_BYTES`]), the M3 output buffer
/// ([`MAX_JOIN_CONFIRMATION_BYTES`]) and this structure. M1 is written
/// straight into the caller's transmit buffer.
pub struct SensorJoin<'c> {
    certificate_bytes: &'c [u8],
    certificate: CertificateView<'c>,
    public_key: [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
    nonce: [u8; 32],
    suite: u8,
    ephemeral: KeyHandle,
    state: JoinState,
    transcript: Digest,
    cluster: u8,
    links: Option<LinkKeyHandles>,
}

impl<'c> SensorJoin<'c> {
    /// Generates the ephemeral ML-KEM key inside the protected store.
    /// `certificate` is this sensor's provisioned, encoded certificate and
    /// `nonce` must come from the health-tested TRNG.
    pub fn begin<K: ProtectedKemStore>(
        store: &mut K,
        certificate: &'c [u8],
        suite: u8,
        nonce: [u8; 32],
    ) -> Result<Self> {
        let view = CertificateView::parse(certificate)?;
        if view.role != ROLE_SENSOR {
            return Err(Error::Authentication);
        }
        let mut public_key = [0u8; ML_KEM_512_PUBLIC_KEY_BYTES];
        let ephemeral = store.generate_ml_kem512_ephemeral(&mut public_key)?;
        Ok(Self {
            certificate_bytes: certificate,
            certificate: view,
            public_key,
            nonce,
            suite,
            ephemeral,
            state: JoinState::AwaitingResponse,
            transcript: [0; DIGEST_BYTES],
            cluster: 0,
            links: None,
        })
    }

    pub fn state(&self) -> JoinState {
        self.state
    }

    pub fn sensor_id(&self) -> u16 {
        self.certificate.device_id
    }

    /// Transcript hash, valid once M2 has been accepted.
    pub fn transcript(&self) -> &Digest {
        &self.transcript
    }

    pub fn request_len(&self) -> usize {
        4 + self.certificate_bytes.len() + 2 + ML_KEM_512_PUBLIC_KEY_BYTES + 32 + 1
    }

    /// Writes M1 in the host wire format and returns its length.
    pub fn write_request(&self, output: &mut [u8]) -> Result<usize> {
        let len = self.request_len();
        if output.len() < len {
            return Err(Error::Capacity);
        }
        let certificate_len = self.certificate_bytes.len();
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            output[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&(certificate_len as u32).to_le_bytes());
        put(self.certificate_bytes);
        put(&(ML_KEM_512_PUBLIC_KEY_BYTES as u16).to_le_bytes());
        put(&self.public_key);
        put(&self.nonce);
        put(&[self.suite]);
        Ok(len)
    }

    fn transcript_hash(&self, response: &JoinResponseView<'_>) -> Digest {
        let gateway = &response.gateway_certificate;
        let own_header = self.certificate.signed_header();
        let gateway_header = gateway.signed_header();
        let own = self.certificate.certified_parts(&own_header);
        let theirs = gateway.certified_parts(&gateway_header);
        hash(&[
            TRANSCRIPT_LABEL,
            REQUEST_LABEL,
            own[0],
            own[1],
            own[2],
            own[3],
            own[4],
            // The authority's evidence is framed by its length, so that what
            // was certified and the evidence for it cannot be split in two
            // ways.
            &(self.certificate.pa_signature.len() as u32).to_le_bytes(),
            self.certificate.pa_signature,
            &(ML_KEM_512_PUBLIC_KEY_BYTES as u32).to_le_bytes(),
            &self.public_key,
            &self.nonce,
            &[self.suite],
            response.kem_ciphertext,
            theirs[0],
            theirs[1],
            theirs[2],
            theirs[3],
            theirs[4],
            &(gateway.pa_signature.len() as u32).to_le_bytes(),
            gateway.pa_signature,
            response.parameters_bytes,
        ])
    }

    fn accept_response<K: ProtectedKemStore, S: JoinSignatures>(
        &mut self,
        store: &mut K,
        signatures: &mut S,
        response: &[u8],
        trust: &JoinTrust<'_>,
        confirmation: &mut [u8],
    ) -> Result<usize> {
        if confirmation.len() < MAX_JOIN_CONFIRMATION_BYTES {
            return Err(Error::Capacity);
        }
        let response = JoinResponseView::parse(response)?;
        if response.parameters.suite_id != SUITE_ML_KEM_512_ML_DSA_44_ASCON {
            return Err(Error::InvalidConfiguration);
        }
        if response.parameters.suite_id != self.suite {
            return Err(Error::Downgrade);
        }
        response.gateway_certificate.verify(
            ROLE_GATEWAY,
            trust.epoch,
            trust.revoked,
            &trust.authority,
            signatures,
        )?;
        let transcript = self.transcript_hash(&response);
        signatures
            .verify(
                response.gateway_certificate.verifying_key,
                &[&transcript],
                response.transcript_signature,
            )
            .map_err(|_| Error::Authentication)?;

        // The ephemeral key is single-use. It is erased, and the erasure is
        // checked, before any byte of M3 is produced.
        let links = decapsulate_derive_and_erase(
            store,
            self.ephemeral,
            response.kem_ciphertext,
            &transcript,
            self.certificate.device_id,
            response.gateway_certificate.device_id,
            response.parameters.cluster_id,
        )?;

        let signature_len =
            signatures.sign(&[CONFIRMATION_LABEL, &transcript], &mut confirmation[2..])?;
        if signature_len > ML_DSA_44_SIGNATURE_BYTES {
            return Err(Error::Capacity);
        }
        confirmation[..2].copy_from_slice(&(signature_len as u16).to_le_bytes());
        let sealed_at = 2 + signature_len + 2;
        let sealed_len = store.seal(
            links.uplink,
            &confirm_nonce(
                response.parameters.cluster_id,
                self.certificate.device_id,
                UPLINK,
            ),
            &transcript,
            FINISHED,
            &mut confirmation[sealed_at..],
        )?;
        confirmation[2 + signature_len..sealed_at]
            .copy_from_slice(&(sealed_len as u16).to_le_bytes());

        self.transcript = transcript;
        self.cluster = response.parameters.cluster_id;
        self.links = Some(links);
        Ok(sealed_at + sealed_len)
    }

    /// Processes a complete, reassembled M2 and writes M3 into
    /// `confirmation`, returning its length.
    ///
    /// The gateway certificate and the transcript signature are verified
    /// before the ML-KEM key is used. On every failure the ephemeral key is
    /// erased and the join ends in `Failed`; no M3 is produced.
    pub fn handle_response<K: ProtectedKemStore, S: JoinSignatures>(
        &mut self,
        store: &mut K,
        signatures: &mut S,
        response: &[u8],
        trust: &JoinTrust<'_>,
        confirmation: &mut [u8],
    ) -> Result<usize> {
        if self.state != JoinState::AwaitingResponse {
            return Err(Error::InvalidState);
        }
        match self.accept_response(store, signatures, response, trust, confirmation) {
            Ok(len) => {
                self.state = JoinState::AwaitingRosterAck;
                Ok(len)
            }
            Err(error) => {
                self.state = JoinState::Failed;
                confirmation.fill(0);
                store.erase(self.ephemeral)?;
                if !store.is_erased(self.ephemeral)? {
                    return Err(Error::KeyErasure);
                }
                Err(error)
            }
        }
    }

    /// Verifies M4 under the downlink key and admits the link keys.
    pub fn handle_roster_ack<K: ProtectedKemStore>(
        &mut self,
        store: &mut K,
        roster_ack: &[u8],
    ) -> Result<LinkKeyHandles> {
        if self.state != JoinState::AwaitingRosterAck {
            return Err(Error::InvalidState);
        }
        let links = self.links.ok_or(Error::InvalidState)?;
        let mut plaintext = [0u8; ROSTER_CONFIRMED.len()];
        let opened = if roster_ack.len() == JOIN_ROSTER_ACK_BYTES {
            store.open(
                links.downlink,
                &confirm_nonce(self.cluster, self.certificate.device_id, DOWNLINK),
                &self.transcript,
                roster_ack,
                &mut plaintext,
            )
        } else {
            Err(Error::Authentication)
        };
        if opened == Ok(ROSTER_CONFIRMED.len()) && plaintext == ROSTER_CONFIRMED {
            self.state = JoinState::Established;
            Ok(links)
        } else {
            // Unconfirmed link keys must not survive a failed join.
            self.state = JoinState::Failed;
            self.links = None;
            store.erase(links.uplink)?;
            store.erase(links.downlink)?;
            Err(Error::Authentication)
        }
    }

    /// Cancels a join in progress and erases every key it created.
    pub fn abort<K: ProtectedKemStore>(&mut self, store: &mut K) -> Result<()> {
        let previous = self.state;
        self.state = JoinState::Failed;
        if previous == JoinState::AwaitingResponse {
            store.erase(self.ephemeral)?;
            if !store.is_erased(self.ephemeral)? {
                return Err(Error::KeyErasure);
            }
        }
        if previous == JoinState::AwaitingRosterAck {
            if let Some(links) = self.links.take() {
                store.erase(links.uplink)?;
                store.erase(links.downlink)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
        out[*at..*at + 2].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        out[*at + 2..*at + 2 + bytes.len()].copy_from_slice(bytes);
        *at += 2 + bytes.len();
    }

    fn certificate(out: &mut [u8], id: u16, role: u8, key: &[u8], signature: &[u8]) -> usize {
        out[..2].copy_from_slice(&id.to_le_bytes());
        out[2] = role;
        out[3..7].copy_from_slice(&0u32.to_le_bytes());
        out[7..11].copy_from_slice(&100u32.to_le_bytes());
        let mut at = 11;
        put16(out, &mut at, key);
        put16(out, &mut at, signature);
        at
    }

    #[test]
    fn join_objects_fit_the_fixed_buffers() {
        assert_eq!(MAX_CERTIFICATE_BYTES, 5_276);
        assert_eq!(SENSOR_CERTIFICATE_BYTES, 4_636);
        assert_eq!(MAX_JOIN_REQUEST_BYTES, 5_512);
        assert_eq!(MAX_JOIN_RESPONSE_BYTES, 9_374);
        assert_eq!(MAX_JOIN_CONFIRMATION_BYTES, 2_459);
        assert_eq!(JOIN_ROSTER_ACK_BYTES, 43);
        assert_eq!(MAX_JOIN_FRAGMENTS, 147);
        let buffer = JoinObjectBuffer::new();
        assert!(buffer.capacity() >= MAX_JOIN_RESPONSE_BYTES);
        // Static RAM for a join stays under 16 kB.
        const {
            assert!(MAX_JOIN_OBJECT_BYTES <= MAX_OBJECT_BUFFER_BYTES);
            assert!(
                core::mem::size_of::<JoinObjectBuffer>()
                    + core::mem::size_of::<SensorJoin<'static>>()
                    + MAX_JOIN_CONFIRMATION_BYTES
                    < 16 * 1024
            );
        }
    }

    #[test]
    fn object_buffer_reassembles_out_of_order_and_checks_the_digest() {
        let mut object = [0u8; 300];
        for (index, byte) in object.iter_mut().enumerate() {
            *byte = (index * 7) as u8;
        }
        let digest = hash(&[FRAGMENT_LABEL, &object]);
        let mut buffer = ObjectBuffer::<512>::new();
        buffer.begin(3, 300, digest).unwrap();
        assert_eq!(buffer.finish(), Err(Error::Incomplete));
        for index in [4usize, 0, 2, 1, 3] {
            let start = index * FRAGMENT_BYTES;
            let end = (start + FRAGMENT_BYTES).min(300);
            buffer
                .push(3, start as u16, 300, &object[start..end])
                .unwrap();
        }
        // An exact duplicate is harmless; a conflicting one is rejected.
        buffer.push(3, 64, 300, &object[64..128]).unwrap();
        assert_eq!(buffer.push(3, 64, 300, &[0xff; 64]), Err(Error::Fragment));
        assert_eq!(buffer.finish().unwrap(), &object[..]);

        let mut wrong = digest;
        wrong[0] ^= 1;
        buffer.begin(3, 300, wrong).unwrap();
        for index in 0..5usize {
            let start = index * FRAGMENT_BYTES;
            let end = (start + FRAGMENT_BYTES).min(300);
            buffer
                .push(3, start as u16, 300, &object[start..end])
                .unwrap();
        }
        assert_eq!(buffer.finish(), Err(Error::Authentication));
    }

    #[test]
    fn object_buffer_rejects_inconsistent_fragments() {
        let mut buffer = ObjectBuffer::<512>::new();
        assert_eq!(buffer.push(1, 0, 100, &[0; 64]), Err(Error::InvalidState));
        assert_eq!(buffer.begin(1, 513, [0; 32]), Err(Error::Capacity));
        assert_eq!(buffer.begin(1, 0, [0; 32]), Err(Error::Capacity));
        buffer.begin(1, 100, [0; 32]).unwrap();
        // Wrong object, wrong total, unaligned, empty, oversized, overrun,
        // and a short fragment that is not the last one.
        assert_eq!(buffer.push(2, 0, 100, &[0; 64]), Err(Error::Fragment));
        assert_eq!(buffer.push(1, 0, 99, &[0; 64]), Err(Error::Fragment));
        assert_eq!(buffer.push(1, 1, 100, &[0; 64]), Err(Error::Fragment));
        assert_eq!(buffer.push(1, 0, 100, &[]), Err(Error::Fragment));
        assert_eq!(buffer.push(1, 0, 100, &[0; 65]), Err(Error::Fragment));
        assert_eq!(buffer.push(1, 64, 100, &[0; 37]), Err(Error::Fragment));
        assert_eq!(buffer.push(1, 0, 100, &[0; 10]), Err(Error::Fragment));
        buffer.push(1, 64, 100, &[0; 36]).unwrap();
        assert!(!buffer.is_complete());
    }

    #[test]
    fn certificate_and_response_views_parse_in_place() {
        let mut certificate_bytes = [0u8; 64];
        let len = certificate(
            &mut certificate_bytes,
            100,
            ROLE_GATEWAY,
            &[7; 20],
            &[9; 12],
        );
        let view = CertificateView::parse(&certificate_bytes[..len]).unwrap();
        assert_eq!(view.device_id, 100);
        assert_eq!(view.role, ROLE_GATEWAY);
        assert_eq!(view.valid_until, 100);
        assert_eq!(view.verifying_key, &[7; 20]);
        assert_eq!(view.pa_signature, &[9; 12]);
        // Trailing bytes, truncation and an unknown role are rejected.
        assert_eq!(
            CertificateView::parse(&certificate_bytes[..len + 1]),
            Err(Error::Malformed)
        );
        assert_eq!(
            CertificateView::parse(&certificate_bytes[..len - 1]),
            Err(Error::Malformed)
        );
        certificate_bytes[2] = 9;
        assert_eq!(
            CertificateView::parse(&certificate_bytes[..len]),
            Err(Error::Malformed)
        );
        certificate_bytes[2] = ROLE_GATEWAY;

        let parameters: [u8; 13] = [1, 32, 22, 4, 44, 1, 0, 4, 0, 0, 255, 255, 1];
        let mut response = [0u8; 1024];
        let mut at = 0;
        put16(&mut response, &mut at, &[5; ML_KEM_512_CIPHERTEXT_BYTES]);
        response[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
        at += 4;
        response[at..at + len].copy_from_slice(&certificate_bytes[..len]);
        at += len;
        response[at..at + 13].copy_from_slice(&parameters);
        at += 13;
        put16(&mut response, &mut at, &[3; 40]);
        let view = JoinResponseView::parse(&response[..at]).unwrap();
        assert_eq!(view.kem_ciphertext, &[5; ML_KEM_512_CIPHERTEXT_BYTES]);
        assert_eq!(view.gateway_certificate.device_id, 100);
        assert_eq!(view.parameters.threshold, 22);
        assert_eq!(view.parameters.epoch_seconds, 300);
        assert_eq!(view.parameters.rekey_epochs, 1024);
        assert_eq!(view.transcript_signature, &[3; 40]);
        assert_eq!(
            JoinResponseView::parse(&response[..at - 1]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn join_parameters_follow_the_host_validation_rules() {
        let valid: [u8; 13] = [1, 32, 22, 4, 44, 1, 0, 4, 0, 0, 255, 255, 1];
        JoinParametersView::parse(&valid).unwrap();
        for (index, value) in [(1usize, 8u8), (2, 16), (3, 9), (4, 1), (12, 3)] {
            let mut invalid = valid;
            invalid[index] = value;
            if index == 4 {
                invalid[5] = 0;
            }
            assert_eq!(
                JoinParametersView::parse(&invalid),
                Err(Error::InvalidConfiguration),
                "field {index}"
            );
        }
        assert_eq!(
            JoinParametersView::parse(&valid[..12]),
            Err(Error::Malformed)
        );
    }
}
