//! Wire-level ML-KEM-512 + ML-DSA-44 authenticated join state machine.

use std::collections::BTreeSet;

use crate::{
    Digest, Epoch, NodeId,
    crypto::{nonce, open, seal},
    error::{Error, Result},
    join::{
        DeviceCertificate, DeviceRole, JoinConfirmation, JoinParameters, JoinRequest, JoinResponse,
        SUITE_ML_KEM_512_ML_DSA_44_ASCON, SessionKeys, confirmation_bytes, derive_session_keys,
        join_transcript_hash,
    },
    pqc::{
        DeviceIdentity, MlDsa44Verifier, MlDsa65Verifier, MlKem512Decapsulator,
        ml_kem_512_encapsulate,
    },
    protocol::{AttestationSigner, AttestationVerifier},
};

const CONFIRM_EPOCH: Epoch = 0;
const CONFIRM_SEQUENCE: u32 = 0;
const UPLINK: u8 = 0;
const DOWNLINK: u8 = 1;
const FINISHED: &[u8] = b"EPICWSN-v1/finished";
const ROSTER_CONFIRMED: &[u8] = b"EPICWSN-v1/roster-confirmed";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinEvidence {
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub confirmation_bytes: usize,
    pub kem_ciphertext_bytes: usize,
    pub transcript: Digest,
}

pub fn issue_ml_dsa_certificate(
    device_id: NodeId,
    role: DeviceRole,
    valid_from: Epoch,
    valid_until: Epoch,
    identity: &(impl DeviceIdentity + AttestationSigner),
    provisioning_authority: &impl AttestationSigner,
) -> DeviceCertificate {
    let mut certificate = DeviceCertificate {
        device_id,
        role,
        verifying_key: identity.public_key_bytes(),
        valid_from,
        valid_until,
        pa_signature: Vec::new(),
        key_commitment: None,
    };
    certificate.issue(provisioning_authority);
    certificate
}

/// A certificate for `identity` that the authority has yet to certify: the
/// input of [`crate::merkle::issue_merkle_certificates`]. A sensor that
/// commits its generation keys passes the commitment.
pub fn unissued_certificate(
    device_id: NodeId,
    role: DeviceRole,
    valid_from: Epoch,
    valid_until: Epoch,
    identity: &impl DeviceIdentity,
    key_commitment: Option<crate::merkle::KeyCommitment>,
) -> DeviceCertificate {
    DeviceCertificate {
        device_id,
        role,
        verifying_key: identity.public_key_bytes(),
        valid_from,
        valid_until,
        pa_signature: Vec::new(),
        key_commitment,
    }
}

pub(crate) fn verifier_from_certificate(
    certificate: &DeviceCertificate,
) -> Result<Box<dyn AttestationVerifier>> {
    // Try ML-DSA-65 first (PA/gateway), fall back to ML-DSA-44 (sensor).
    if let Ok(verifier) = MlDsa65Verifier::from_public_key_bytes(&certificate.verifying_key) {
        return Ok(Box::new(verifier));
    }
    MlDsa44Verifier::from_public_key_bytes(&certificate.verifying_key)
        .map(|v| Box::new(v) as Box<dyn AttestationVerifier>)
}

fn identity_matches_certificate(
    identity: &impl AttestationSigner,
    certificate: &DeviceCertificate,
) -> Result<()> {
    let verifier = verifier_from_certificate(certificate)?;
    let challenge = b"EPICWSN-v1/certificate-key-possession";
    if verifier.verify(challenge, &identity.sign(challenge)) {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

pub struct SensorJoin {
    request: JoinRequest,
    decapsulator: MlKem512Decapsulator,
}

impl SensorJoin {
    pub fn begin(
        certificate: DeviceCertificate,
        requested_suite: u8,
        nonce_value: [u8; 32],
    ) -> Result<(Self, Vec<u8>)> {
        if certificate.role != DeviceRole::Sensor {
            return Err(Error::Authentication);
        }
        let decapsulator = MlKem512Decapsulator::generate();
        let request = JoinRequest {
            certificate,
            ephemeral_kem_public_key: decapsulator.public_key_bytes()?,
            nonce: nonce_value,
            requested_suite,
        };
        let wire = request.encode()?;
        Ok((
            Self {
                request,
                decapsulator,
            },
            wire,
        ))
    }

    pub fn handle_response(
        mut self,
        response_wire: &[u8],
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
        provisioning_authority: &impl AttestationVerifier,
        sensor_identity: &impl AttestationSigner,
    ) -> Result<(SensorPendingJoin, Vec<u8>)> {
        identity_matches_certificate(sensor_identity, &self.request.certificate)?;
        let response = JoinResponse::decode(response_wire)?;
        if response.parameters.suite_id != SUITE_ML_KEM_512_ML_DSA_44_ASCON {
            return Err(Error::InvalidConfig(
                "wire join implements only suite 0x01 (ML-KEM-512/ML-DSA-44/Ascon)",
            ));
        }
        let gateway_verifier = verifier_from_certificate(&response.aggregator_certificate)?;
        let transcript = response.authenticate(
            &self.request,
            epoch,
            revoked,
            provisioning_authority,
            &gateway_verifier,
            DeviceRole::Gateway,
        )?;
        // The ephemeral decapsulation key is single-use.  Destroy and verify
        // it immediately after M2 decapsulation, before constructing or
        // releasing M3.  This is stronger than retaining it until M4: the key
        // is absent for the remainder of the handshake.
        let shared_secret = self
            .decapsulator
            .decapsulate_and_erase(&response.kem_ciphertext)?;
        self.decapsulator.verify_erased()?;
        let keys = derive_session_keys(
            shared_secret.as_bytes(),
            &transcript,
            self.request.certificate.device_id,
            response.aggregator_certificate.device_id,
            response.parameters.cluster.cluster_id,
        );
        let confirmation_nonce = nonce(
            response.parameters.cluster.cluster_id,
            self.request.certificate.device_id,
            UPLINK,
            CONFIRM_EPOCH,
            CONFIRM_SEQUENCE,
        );
        let confirmation = JoinConfirmation {
            transcript_signature: sensor_identity.sign(&confirmation_bytes(&transcript)),
            finished: seal(&keys.uplink, &confirmation_nonce, &transcript, FINISHED)?,
        };
        let confirmation_wire = confirmation.encode()?;
        Ok((
            SensorPendingJoin {
                transcript,
                sensor_id: self.request.certificate.device_id,
                cluster_id: response.parameters.cluster.cluster_id,
                keys,
                ephemeral_kem_key_erased: true,
            },
            confirmation_wire,
        ))
    }

    /// Cancels an in-progress join and verifies that its ephemeral ML-KEM
    /// private key has been destroyed.
    pub fn abort(mut self) -> Result<()> {
        self.decapsulator.erase()?;
        self.decapsulator.verify_erased()
    }
}

pub struct GatewayPendingJoin {
    transcript: Digest,
    sensor_id: NodeId,
    cluster_id: u8,
    keys: SessionKeys,
    sensor_verifier: Box<dyn AttestationVerifier>,
    evidence: JoinEvidence,
}

pub fn gateway_accept_request(
    request_wire: &[u8],
    epoch: Epoch,
    revoked: &BTreeSet<NodeId>,
    provisioning_authority: &impl AttestationVerifier,
    gateway_certificate: &DeviceCertificate,
    gateway_identity: &impl AttestationSigner,
    parameters: JoinParameters,
) -> Result<(GatewayPendingJoin, Vec<u8>)> {
    parameters.validate()?;
    if parameters.suite_id != SUITE_ML_KEM_512_ML_DSA_44_ASCON {
        return Err(Error::InvalidConfig(
            "wire join implements only suite 0x01 (ML-KEM-512/ML-DSA-44/Ascon)",
        ));
    }
    identity_matches_certificate(gateway_identity, gateway_certificate)?;
    gateway_certificate.verify(DeviceRole::Gateway, epoch, revoked, provisioning_authority)?;
    let request = JoinRequest::decode(request_wire)?;
    request
        .certificate
        .verify(DeviceRole::Sensor, epoch, revoked, provisioning_authority)?;
    if request.requested_suite != parameters.suite_id {
        return Err(Error::Downgrade);
    }
    let sensor_verifier = verifier_from_certificate(&request.certificate)?;
    let (kem_ciphertext, shared_secret) =
        ml_kem_512_encapsulate(&request.ephemeral_kem_public_key)?;
    let transcript =
        join_transcript_hash(&request, &kem_ciphertext, gateway_certificate, &parameters);
    let mut response = JoinResponse {
        kem_ciphertext,
        aggregator_certificate: gateway_certificate.clone(),
        parameters: parameters.clone(),
        transcript_signature: Vec::new(),
    };
    response.transcript_signature = gateway_identity.sign(&transcript);
    let response_wire = response.encode()?;
    let keys = derive_session_keys(
        shared_secret.as_bytes(),
        &transcript,
        request.certificate.device_id,
        gateway_certificate.device_id,
        parameters.cluster.cluster_id,
    );
    let evidence = JoinEvidence {
        request_bytes: request_wire.len(),
        response_bytes: response_wire.len(),
        confirmation_bytes: 0,
        kem_ciphertext_bytes: response.kem_ciphertext.len(),
        transcript,
    };
    Ok((
        GatewayPendingJoin {
            transcript,
            sensor_id: request.certificate.device_id,
            cluster_id: parameters.cluster.cluster_id,
            keys,
            sensor_verifier,
            evidence,
        },
        response_wire,
    ))
}

impl GatewayPendingJoin {
    pub fn handle_confirmation(
        mut self,
        confirmation_wire: &[u8],
    ) -> Result<(GatewayEstablishedJoin, Vec<u8>)> {
        let confirmation = JoinConfirmation::decode(confirmation_wire)?;
        if !self.sensor_verifier.verify(
            &confirmation_bytes(&self.transcript),
            &confirmation.transcript_signature,
        ) {
            return Err(Error::Authentication);
        }
        let confirmation_nonce = nonce(
            self.cluster_id,
            self.sensor_id,
            UPLINK,
            CONFIRM_EPOCH,
            CONFIRM_SEQUENCE,
        );
        let finished = open(
            &self.keys.uplink,
            &confirmation_nonce,
            &self.transcript,
            &confirmation.finished,
        )?;
        if finished != FINISHED {
            return Err(Error::Authentication);
        }
        let roster_nonce = nonce(
            self.cluster_id,
            self.sensor_id,
            DOWNLINK,
            CONFIRM_EPOCH,
            CONFIRM_SEQUENCE,
        );
        let roster_ack = seal(
            &self.keys.downlink,
            &roster_nonce,
            &self.transcript,
            ROSTER_CONFIRMED,
        )?;
        self.evidence.confirmation_bytes = confirmation_wire.len();
        Ok((
            GatewayEstablishedJoin {
                keys: self.keys,
                evidence: self.evidence,
            },
            roster_ack,
        ))
    }
}

pub struct SensorPendingJoin {
    transcript: Digest,
    sensor_id: NodeId,
    cluster_id: u8,
    keys: SessionKeys,
    ephemeral_kem_key_erased: bool,
}

impl SensorPendingJoin {
    pub fn ephemeral_kem_key_erased(&self) -> bool {
        self.ephemeral_kem_key_erased
    }

    pub fn handle_roster_ack(self, roster_ack: &[u8]) -> Result<SessionKeys> {
        let roster_nonce = nonce(
            self.cluster_id,
            self.sensor_id,
            DOWNLINK,
            CONFIRM_EPOCH,
            CONFIRM_SEQUENCE,
        );
        let plaintext = open(
            &self.keys.downlink,
            &roster_nonce,
            &self.transcript,
            roster_ack,
        )?;
        if plaintext != ROSTER_CONFIRMED {
            return Err(Error::Authentication);
        }
        Ok(self.keys)
    }
}

pub struct GatewayEstablishedJoin {
    pub keys: SessionKeys,
    pub evidence: JoinEvidence,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::ClusterConfig, join::JoinResponse, pqc::MlDsa44Identity};

    struct Fixture {
        pa: MlDsa44Identity,
        sensor: MlDsa44Identity,
        gateway: MlDsa44Identity,
        sensor_certificate: DeviceCertificate,
        gateway_certificate: DeviceCertificate,
        parameters: JoinParameters,
    }

    fn fixture() -> Fixture {
        let pa = MlDsa44Identity::generate();
        let sensor = MlDsa44Identity::generate();
        let gateway = MlDsa44Identity::generate();
        let sensor_certificate =
            issue_ml_dsa_certificate(1, DeviceRole::Sensor, 0, 100, &sensor, &pa);
        let gateway_certificate =
            issue_ml_dsa_certificate(100, DeviceRole::Gateway, 0, 100, &gateway, &pa);
        Fixture {
            pa,
            sensor,
            gateway,
            sensor_certificate,
            gateway_certificate,
            parameters: JoinParameters {
                cluster: ClusterConfig::default(),
                suite_id: 0x01,
            },
        }
    }

    #[test]
    fn complete_wire_join_authenticates_both_parties_and_confirms_keys() {
        let f = fixture();
        let pa_verifier = f.pa.verifier();
        let revoked = BTreeSet::new();
        let (sensor_join, request) =
            SensorJoin::begin(f.sensor_certificate, 0x01, [7; 32]).unwrap();
        let (gateway_pending, response) = gateway_accept_request(
            &request,
            1,
            &revoked,
            &pa_verifier,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters,
        )
        .unwrap();
        let (sensor_pending, confirmation) = sensor_join
            .handle_response(&response, 1, &revoked, &pa_verifier, &f.sensor)
            .unwrap();
        assert!(sensor_pending.ephemeral_kem_key_erased());
        let (gateway_established, roster_ack) =
            gateway_pending.handle_confirmation(&confirmation).unwrap();
        let sensor_keys = sensor_pending.handle_roster_ack(&roster_ack).unwrap();
        assert_eq!(sensor_keys, gateway_established.keys);
        assert_eq!(gateway_established.evidence.kem_ciphertext_bytes, 768);
    }

    #[test]
    fn corrupted_certificate_and_revoked_sensor_are_rejected() {
        let mut f = fixture();
        let pa_verifier = f.pa.verifier();
        f.sensor_certificate.pa_signature[0] ^= 1;
        let (sensor_join, request) =
            SensorJoin::begin(f.sensor_certificate, 0x01, [7; 32]).unwrap();
        let result = gateway_accept_request(
            &request,
            1,
            &BTreeSet::new(),
            &pa_verifier,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters.clone(),
        );
        assert!(matches!(result, Err(Error::Authentication)));
        drop(sensor_join);

        let f = fixture();
        let pa_verifier = f.pa.verifier();
        let (_sensor_join, request) =
            SensorJoin::begin(f.sensor_certificate, 0x01, [7; 32]).unwrap();
        let result = gateway_accept_request(
            &request,
            1,
            &BTreeSet::from([1]),
            &pa_verifier,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters,
        );
        assert!(matches!(result, Err(Error::Authentication)));
    }

    #[test]
    fn suite_downgrade_is_rejected_before_encapsulation() {
        let f = fixture();
        let pa_verifier = f.pa.verifier();
        let (_sensor_join, request) =
            SensorJoin::begin(f.sensor_certificate, 0x02, [7; 32]).unwrap();
        let result = gateway_accept_request(
            &request,
            1,
            &BTreeSet::new(),
            &pa_verifier,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters,
        );
        assert!(matches!(result, Err(Error::Downgrade)));
    }

    #[test]
    fn corrupted_ciphertext_and_confirmation_fail_closed() {
        let f = fixture();
        let pa_verifier = f.pa.verifier();
        let revoked = BTreeSet::new();
        let (sensor_join, request) =
            SensorJoin::begin(f.sensor_certificate.clone(), 0x01, [7; 32]).unwrap();
        let (mut gateway_pending, response) = gateway_accept_request(
            &request,
            1,
            &revoked,
            &pa_verifier,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters.clone(),
        )
        .unwrap();
        let decoded_request = JoinRequest::decode(&request).unwrap();
        let mut decoded = JoinResponse::decode(&response).unwrap();
        decoded.kem_ciphertext[0] ^= 1;
        let corrupted_transcript = join_transcript_hash(
            &decoded_request,
            &decoded.kem_ciphertext,
            &decoded.aggregator_certificate,
            &decoded.parameters,
        );
        decoded.transcript_signature = f.gateway.sign(&corrupted_transcript);
        gateway_pending.transcript = corrupted_transcript;
        let corrupted_response = decoded.encode().unwrap();
        let (_sensor_pending, confirmation) = sensor_join
            .handle_response(&corrupted_response, 1, &revoked, &pa_verifier, &f.sensor)
            .unwrap();
        assert!(matches!(
            gateway_pending.handle_confirmation(&confirmation),
            Err(Error::Authentication)
        ));

        let (sensor_join, request) =
            SensorJoin::begin(f.sensor_certificate, 0x01, [8; 32]).unwrap();
        let (gateway_pending, response) = gateway_accept_request(
            &request,
            1,
            &revoked,
            &pa_verifier,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters,
        )
        .unwrap();
        let (_sensor_pending, mut confirmation) = sensor_join
            .handle_response(&response, 1, &revoked, &pa_verifier, &f.sensor)
            .unwrap();
        *confirmation.last_mut().unwrap() ^= 1;
        assert!(matches!(
            gateway_pending.handle_confirmation(&confirmation),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn malformed_ml_kem_ciphertext_length_is_rejected() {
        let mut decapsulator = MlKem512Decapsulator::generate();
        assert!(matches!(
            decapsulator.decapsulate_and_erase(&[0; 767]),
            Err(Error::InvalidFrame)
        ));
        assert!(decapsulator.is_erased());
        assert!(matches!(
            decapsulator.decapsulate_and_erase(&[0; 768]),
            Err(Error::InvalidState)
        ));
    }

    #[test]
    fn cancelled_join_erases_ephemeral_ml_kem_key() {
        let f = fixture();
        let (sensor_join, _request) =
            SensorJoin::begin(f.sensor_certificate, 0x01, [9; 32]).unwrap();
        sensor_join.abort().unwrap();
    }

    #[test]
    fn crypto_standard_provenance_is_packaged_with_the_binary() {
        assert!(crate::pqc::CRYPTO_PROVENANCE.contains("FIPS 203"));
        assert!(crate::pqc::CRYPTO_PROVENANCE.contains("FIPS 204"));
        assert!(crate::pqc::CRYPTO_PROVENANCE.contains("SP 800-227"));
        assert!(crate::pqc::CRYPTO_PROVENANCE.contains("pending errata"));
    }
}
