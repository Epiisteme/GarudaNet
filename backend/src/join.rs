//! Authenticated join transcript and PA-rooted identity policy from design §7.
//!
//! Radio fragmentation is handled by `fragment`; this module deliberately
//! operates on complete objects so certificate and transcript verification
//! happens before any session key is admitted.

use std::collections::BTreeSet;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    Digest, Epoch, NodeId,
    config::ClusterConfig,
    crypto::{AeadKey, derive_key, hash},
    error::{Error, Result},
    merkle::{COMMITMENT_LABEL, KeyCommitment},
    protocol::{AttestationSigner, AttestationVerifier},
};

pub const SUITE_ML_KEM_512_ML_DSA_44_ASCON: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeviceRole {
    Sensor = 1,
    Aggregator = 2,
    Gateway = 3,
}

impl TryFrom<u8> for DeviceRole {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Sensor),
            2 => Ok(Self::Aggregator),
            3 => Ok(Self::Gateway),
            _ => Err(Error::InvalidFrame),
        }
    }
}

pub(crate) fn push_len16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::InvalidFrame)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Bounds-checked reader shared by every wire decoder in this crate.
pub(crate) struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(len).ok_or(Error::InvalidFrame)?;
        let bytes = self
            .input
            .get(self.offset..end)
            .ok_or(Error::InvalidFrame)?;
        self.offset = end;
        Ok(bytes)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::InvalidFrame)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(crate) fn len16(&mut self) -> Result<Vec<u8>> {
        let len = usize::from(self.u16()?);
        Ok(self.take(len)?.to_vec())
    }

    pub(crate) fn remaining(&self) -> usize {
        self.input.len() - self.offset
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(Error::InvalidFrame)
        }
    }
}

/// A device's identity key, certified by the provisioning authority.
///
/// `pa_signature` is the authority's evidence for the certificate. It is an
/// ML-DSA-65 signature, or, when the authority certifies its devices in a
/// batch, the certificate's inclusion proof under the batch's
/// [`crate::merkle::MerkleAnchor`]. Which of the two a device accepts follows
/// from what it was provisioned with, the authority's key or an anchor, and
/// is never negotiated.
///
/// A sensor's certificate may also carry `key_commitment`, which fixes the
/// ML-KEM keys the sensor advertises in a run of mask-key generations. It
/// is part of what the authority certifies and of the join transcript. On
/// the wire it follows the evidence, so a certificate without one is
/// encoded as before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertificate {
    pub device_id: NodeId,
    pub role: DeviceRole,
    pub verifying_key: Vec<u8>,
    pub valid_from: Epoch,
    pub valid_until: Epoch,
    pub pa_signature: Vec<u8>,
    pub key_commitment: Option<KeyCommitment>,
}

impl DeviceCertificate {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-v1/device-certificate".to_vec();
        out.extend_from_slice(&self.device_id.to_le_bytes());
        out.push(self.role as u8);
        out.extend_from_slice(&self.valid_from.to_le_bytes());
        out.extend_from_slice(&self.valid_until.to_le_bytes());
        out.extend_from_slice(&(self.verifying_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.verifying_key);
        if let Some(commitment) = &self.key_commitment {
            out.extend_from_slice(COMMITMENT_LABEL);
            out.extend_from_slice(&commitment.encode());
        }
        out
    }

    pub fn issue(&mut self, pa: &impl AttestationSigner) {
        self.pa_signature = pa.sign(&self.signing_bytes());
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.device_id.to_le_bytes());
        out.push(self.role as u8);
        out.extend_from_slice(&self.valid_from.to_le_bytes());
        out.extend_from_slice(&self.valid_until.to_le_bytes());
        push_len16(&mut out, &self.verifying_key)?;
        push_len16(&mut out, &self.pa_signature)?;
        if let Some(commitment) = &self.key_commitment {
            if self.role != DeviceRole::Sensor {
                return Err(Error::InvalidFrame);
            }
            out.extend_from_slice(&commitment.encode());
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let mut certificate = Self {
            device_id: cursor.u16()?,
            role: DeviceRole::try_from(cursor.u8()?)?,
            valid_from: cursor.u32()?,
            valid_until: cursor.u32()?,
            verifying_key: cursor.len16()?,
            pa_signature: cursor.len16()?,
            key_commitment: None,
        };
        if cursor.remaining() != 0 {
            // Only a sensor advertises mask keys.
            if certificate.role != DeviceRole::Sensor {
                return Err(Error::InvalidFrame);
            }
            certificate.key_commitment = Some(KeyCommitment::decode(
                cursor.take(KeyCommitment::ENCODED_BYTES)?,
            )?);
        }
        cursor.finish()?;
        Ok(certificate)
    }

    pub fn verify(
        &self,
        expected_role: DeviceRole,
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
        pa: &impl AttestationVerifier,
    ) -> Result<()> {
        self.check_policy(expected_role, epoch, revoked)?;
        if !pa.verify(&self.signing_bytes(), &self.pa_signature) {
            return Err(Error::Authentication);
        }
        Ok(())
    }

    /// Role, validity window, revocation and the shape of a commitment:
    /// everything [`verify`](Self::verify) checks apart from the authority's
    /// evidence. It authenticates nothing. It is for a certificate whose
    /// certification was established another way, as a leaf of a subtree
    /// recomputed whole and compared with an anchor.
    pub fn check_policy(
        &self,
        expected_role: DeviceRole,
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
    ) -> Result<()> {
        if self.role != expected_role
            || self.valid_from > epoch
            || epoch > self.valid_until
            || revoked.contains(&self.device_id)
            || self.key_commitment.is_some_and(|commitment| {
                self.role != DeviceRole::Sensor
                    || !(1..=crate::merkle::MAX_HEIGHT).contains(&commitment.height)
            })
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinParameters {
    pub cluster: ClusterConfig,
    pub suite_id: u8,
}

impl JoinParameters {
    pub fn validate(&self) -> Result<()> {
        self.cluster.validate()?;
        if !matches!(self.suite_id, 0x01 | 0x02) {
            return Err(Error::InvalidConfig("unsupported cryptographic suite"));
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; 13] {
        let mut out = [0u8; 13];
        out[..12].copy_from_slice(&self.cluster.encode());
        out[12] = self.suite_id;
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() != 13 {
            return Err(Error::InvalidFrame);
        }
        let parameters = Self {
            cluster: ClusterConfig::decode(&input[..12])?,
            suite_id: input[12],
        };
        parameters.validate()?;
        Ok(parameters)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequest {
    pub certificate: DeviceCertificate,
    pub ephemeral_kem_public_key: Vec<u8>,
    pub nonce: [u8; 32],
    pub requested_suite: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinResponse {
    pub kem_ciphertext: Vec<u8>,
    pub aggregator_certificate: DeviceCertificate,
    pub parameters: JoinParameters,
    pub transcript_signature: Vec<u8>,
}

impl JoinResponse {
    pub fn authenticate(
        &self,
        request: &JoinRequest,
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
        pa: &impl AttestationVerifier,
        aggregator_identity: &impl AttestationVerifier,
        expected_responder_role: DeviceRole,
    ) -> Result<Digest> {
        self.parameters.validate()?;
        if self.parameters.suite_id != request.requested_suite {
            return Err(Error::Downgrade);
        }
        self.aggregator_certificate
            .verify(expected_responder_role, epoch, revoked, pa)?;
        let transcript = join_transcript_hash(
            request,
            &self.kem_ciphertext,
            &self.aggregator_certificate,
            &self.parameters,
        );
        if !aggregator_identity.verify(&transcript, &self.transcript_signature) {
            return Err(Error::Authentication);
        }
        Ok(transcript)
    }
}

impl JoinRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let certificate = self.certificate.encode()?;
        let certificate_len = u32::try_from(certificate.len()).map_err(|_| Error::InvalidFrame)?;
        let mut out = Vec::new();
        out.extend_from_slice(&certificate_len.to_le_bytes());
        out.extend_from_slice(&certificate);
        push_len16(&mut out, &self.ephemeral_kem_public_key)?;
        out.extend_from_slice(&self.nonce);
        out.push(self.requested_suite);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let certificate_len = usize::try_from(cursor.u32()?).map_err(|_| Error::InvalidFrame)?;
        let certificate = DeviceCertificate::decode(cursor.take(certificate_len)?)?;
        let ephemeral_kem_public_key = cursor.len16()?;
        let nonce = cursor.take(32)?.try_into().unwrap();
        let requested_suite = cursor.u8()?;
        cursor.finish()?;
        Ok(Self {
            certificate,
            ephemeral_kem_public_key,
            nonce,
            requested_suite,
        })
    }
}

impl JoinResponse {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let certificate = self.aggregator_certificate.encode()?;
        let certificate_len = u32::try_from(certificate.len()).map_err(|_| Error::InvalidFrame)?;
        let mut out = Vec::new();
        push_len16(&mut out, &self.kem_ciphertext)?;
        out.extend_from_slice(&certificate_len.to_le_bytes());
        out.extend_from_slice(&certificate);
        out.extend_from_slice(&self.parameters.encode());
        push_len16(&mut out, &self.transcript_signature)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let kem_ciphertext = cursor.len16()?;
        let certificate_len = usize::try_from(cursor.u32()?).map_err(|_| Error::InvalidFrame)?;
        let aggregator_certificate = DeviceCertificate::decode(cursor.take(certificate_len)?)?;
        let parameters = JoinParameters::decode(cursor.take(13)?)?;
        let transcript_signature = cursor.len16()?;
        cursor.finish()?;
        Ok(Self {
            kem_ciphertext,
            aggregator_certificate,
            parameters,
            transcript_signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinConfirmation {
    pub transcript_signature: Vec<u8>,
    pub finished: Vec<u8>,
}

impl JoinConfirmation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        push_len16(&mut out, &self.transcript_signature)?;
        push_len16(&mut out, &self.finished)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(input);
        let confirmation = Self {
            transcript_signature: cursor.len16()?,
            finished: cursor.len16()?,
        };
        cursor.finish()?;
        Ok(confirmation)
    }
}

pub fn sign_confirmation(
    transcript_hash: &Digest,
    sensor_identity: &impl AttestationSigner,
) -> Vec<u8> {
    sensor_identity.sign(&confirmation_bytes(transcript_hash))
}

pub fn verify_confirmation(
    transcript_hash: &Digest,
    signature: &[u8],
    sensor_identity: &impl AttestationVerifier,
) -> Result<()> {
    if sensor_identity.verify(&confirmation_bytes(transcript_hash), signature) {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

impl JoinRequest {
    pub fn transcript_bytes(&self) -> Vec<u8> {
        let mut out = b"EPICWSN-v1/join-request".to_vec();
        out.extend_from_slice(&self.certificate.signing_bytes());
        // The authority's evidence is framed by its length, so that what was
        // certified and the evidence for it cannot be split in two ways.
        out.extend_from_slice(&(self.certificate.pa_signature.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.certificate.pa_signature);
        out.extend_from_slice(&(self.ephemeral_kem_public_key.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ephemeral_kem_public_key);
        out.extend_from_slice(&self.nonce);
        out.push(self.requested_suite);
        out
    }
}

pub fn join_transcript_hash(
    request: &JoinRequest,
    kem_ciphertext: &[u8],
    aggregator_certificate: &DeviceCertificate,
    parameters: &JoinParameters,
) -> Digest {
    hash(&[
        b"EPICWSN-v1/join-transcript",
        &request.transcript_bytes(),
        kem_ciphertext,
        &aggregator_certificate.signing_bytes(),
        &(aggregator_certificate.pa_signature.len() as u32).to_le_bytes(),
        &aggregator_certificate.pa_signature,
        &parameters.encode(),
    ])
}

pub fn confirmation_bytes(transcript_hash: &Digest) -> Vec<u8> {
    let mut out = b"EPICWSN-v1/join-confirmation".to_vec();
    out.extend_from_slice(transcript_hash);
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub uplink: AeadKey,
    pub downlink: AeadKey,
}

#[derive(Debug, Zeroize, ZeroizeOnDrop)]
pub struct LinkKeyState {
    active: SessionKeys,
    pending: Option<SessionKeys>,
    generation: u32,
}

impl LinkKeyState {
    pub fn new(active: SessionKeys) -> Self {
        Self {
            active,
            pending: None,
            generation: 0,
        }
    }

    pub fn active(&self) -> &SessionKeys {
        &self.active
    }

    pub fn pending(&self) -> Option<&SessionKeys> {
        self.pending.as_ref()
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn begin_rekey(&mut self, candidate: SessionKeys) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::InvalidState);
        }
        self.pending = Some(candidate);
        Ok(())
    }

    pub fn commit_rekey(&mut self) -> Result<()> {
        let candidate = self.pending.take().ok_or(Error::InvalidState)?;
        self.active = candidate;
        self.generation = self.generation.checked_add(1).ok_or(Error::InvalidState)?;
        Ok(())
    }

    pub fn abort_rekey(&mut self) {
        self.pending = None;
    }
}

pub fn derive_session_keys(
    shared_secret: &[u8],
    transcript_hash: &Digest,
    sensor: NodeId,
    aggregator: NodeId,
    cluster: u8,
) -> SessionKeys {
    let mut context = Vec::with_capacity(5);
    context.extend_from_slice(&sensor.to_le_bytes());
    context.extend_from_slice(&aggregator.to_le_bytes());
    context.push(cluster);
    let mut uplink = [0u8; 16];
    let mut downlink = [0u8; 16];
    derive_key(
        shared_secret,
        transcript_hash,
        b"link/up",
        &context,
        &mut uplink,
    );
    derive_key(
        shared_secret,
        transcript_hash,
        b"link/down",
        &context,
        &mut downlink,
    );
    context.zeroize();
    SessionKeys { uplink, downlink }
}

pub fn derive_pairwise_seed(
    shared_secret: &[u8],
    transcript_hash: &Digest,
    left: NodeId,
    right: NodeId,
) -> [u8; 32] {
    let (first, second) = if left < right {
        (left, right)
    } else {
        (right, left)
    };
    let mut context = [0u8; 4];
    context[..2].copy_from_slice(&first.to_le_bytes());
    context[2..].copy_from_slice(&second.to_le_bytes());
    let mut seed = [0u8; 32];
    derive_key(
        shared_secret,
        transcript_hash,
        b"mask-seed",
        &context,
        &mut seed,
    );
    seed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash;

    struct TestIdentity(u8);
    impl AttestationSigner for TestIdentity {
        fn sign(&self, message: &[u8]) -> Vec<u8> {
            hash(&[b"test-signature", &[self.0], message]).to_vec()
        }
    }
    impl AttestationVerifier for TestIdentity {
        fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            signature == self.sign(message)
        }
    }

    fn certificate(id: NodeId, role: DeviceRole, signer: &TestIdentity) -> DeviceCertificate {
        let mut cert = DeviceCertificate {
            device_id: id,
            role,
            verifying_key: vec![id as u8; 32],
            valid_from: 0,
            valid_until: 10_000,
            pa_signature: Vec::new(),
            key_commitment: None,
        };
        cert.issue(signer);
        cert
    }

    #[test]
    fn transcript_binds_parameters_and_direction_separates_keys() {
        let pa = TestIdentity(1);
        let agn_identity = TestIdentity(2);
        let request = JoinRequest {
            certificate: certificate(7, DeviceRole::Sensor, &pa),
            ephemeral_kem_public_key: vec![4; 800],
            nonce: [5; 32],
            requested_suite: 0x01,
        };
        request
            .certificate
            .verify(DeviceRole::Sensor, 4, &BTreeSet::new(), &pa)
            .unwrap();
        let aggregator = certificate(1, DeviceRole::Aggregator, &pa);
        let params = JoinParameters {
            cluster: ClusterConfig::default(),
            suite_id: 0x01,
        };
        let first = join_transcript_hash(&request, &[9; 768], &aggregator, &params);
        let mut changed = params.clone();
        changed.cluster.threshold += 1;
        let second = join_transcript_hash(&request, &[9; 768], &aggregator, &changed);
        assert_ne!(first, second);
        let keys = derive_session_keys(&[3; 32], &first, 7, 1, 1);
        assert_ne!(keys.uplink, keys.downlink);

        let response = JoinResponse {
            kem_ciphertext: vec![9; 768],
            aggregator_certificate: aggregator,
            parameters: params,
            transcript_signature: agn_identity.sign(&first),
        };
        assert_eq!(
            response
                .authenticate(
                    &request,
                    4,
                    &BTreeSet::new(),
                    &pa,
                    &agn_identity,
                    DeviceRole::Aggregator,
                )
                .unwrap(),
            first
        );
        let sensor_identity = TestIdentity(3);
        let confirmation = sign_confirmation(&first, &sensor_identity);
        verify_confirmation(&first, &confirmation, &sensor_identity).unwrap();
    }

    /// The transcript written out: the authority's evidence of each
    /// certificate is preceded by its length, so that what was certified
    /// and the evidence for it cannot be split in two ways.
    #[test]
    fn the_transcript_frames_the_evidence_of_each_certificate() {
        let pa = TestIdentity(1);
        let mut sensor = certificate(7, DeviceRole::Sensor, &pa);
        sensor.pa_signature = vec![0xa1; 5];
        let mut gateway = certificate(1, DeviceRole::Gateway, &pa);
        gateway.pa_signature = vec![0xb2; 3];
        let request = JoinRequest {
            certificate: sensor.clone(),
            ephemeral_kem_public_key: vec![4; 800],
            nonce: [5; 32],
            requested_suite: 0x01,
        };
        let mut expected = b"EPICWSN-v1/join-request".to_vec();
        expected.extend_from_slice(&sensor.signing_bytes());
        expected.extend_from_slice(&[5, 0, 0, 0]);
        expected.extend_from_slice(&[0xa1; 5]);
        expected.extend_from_slice(&800u32.to_le_bytes());
        expected.extend_from_slice(&[4; 800]);
        expected.extend_from_slice(&[5; 32]);
        expected.push(0x01);
        assert_eq!(request.transcript_bytes(), expected);
        let parameters = JoinParameters {
            cluster: ClusterConfig::default(),
            suite_id: 0x01,
        };
        assert_eq!(
            join_transcript_hash(&request, &[9; 768], &gateway, &parameters),
            hash(&[
                b"EPICWSN-v1/join-transcript",
                &expected,
                &[9; 768],
                &gateway.signing_bytes(),
                &[3, 0, 0, 0],
                &[0xb2; 3],
                &parameters.encode(),
            ])
        );
    }

    #[test]
    fn revocation_and_role_are_enforced() {
        let pa = TestIdentity(1);
        let cert = certificate(7, DeviceRole::Sensor, &pa);
        assert_eq!(
            cert.verify(DeviceRole::Aggregator, 1, &BTreeSet::new(), &pa),
            Err(Error::Authentication)
        );
        assert_eq!(
            cert.verify(DeviceRole::Sensor, 1, &BTreeSet::from([7]), &pa),
            Err(Error::Authentication)
        );
    }

    #[test]
    fn wire_messages_round_trip_and_downgrade_is_rejected() {
        let pa = TestIdentity(1);
        let gateway_identity = TestIdentity(2);
        let request = JoinRequest {
            certificate: certificate(7, DeviceRole::Sensor, &pa),
            ephemeral_kem_public_key: vec![4; 800],
            nonce: [5; 32],
            requested_suite: 0x02,
        };
        assert_eq!(
            JoinRequest::decode(&request.encode().unwrap()).unwrap(),
            request
        );
        let gateway = certificate(1, DeviceRole::Gateway, &pa);
        let parameters = JoinParameters {
            cluster: ClusterConfig::default(),
            suite_id: 0x01,
        };
        let transcript = join_transcript_hash(&request, &[9; 768], &gateway, &parameters);
        let response = JoinResponse {
            kem_ciphertext: vec![9; 768],
            aggregator_certificate: gateway,
            parameters,
            transcript_signature: gateway_identity.sign(&transcript),
        };
        let wire = response.encode().unwrap();
        let decoded = JoinResponse::decode(&wire).unwrap();
        assert_eq!(decoded, response);
        assert_eq!(
            decoded.authenticate(
                &request,
                4,
                &BTreeSet::new(),
                &pa,
                &gateway_identity,
                DeviceRole::Gateway,
            ),
            Err(Error::Downgrade)
        );
    }

    #[test]
    fn make_before_break_keeps_active_key_until_commit() {
        let old = SessionKeys {
            uplink: [1; 16],
            downlink: [2; 16],
        };
        let candidate = SessionKeys {
            uplink: [3; 16],
            downlink: [4; 16],
        };
        let mut state = LinkKeyState::new(old.clone());
        state.begin_rekey(candidate.clone()).unwrap();
        assert_eq!(state.active(), &old);
        assert_eq!(state.pending(), Some(&candidate));
        state.commit_rekey().unwrap();
        assert_eq!(state.active(), &candidate);
        assert_eq!(state.generation(), 1);
    }
}
