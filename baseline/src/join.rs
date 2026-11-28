//! The GarudaNet join with a classical suite: X25519 for the key agreement
//! and Ed25519 for certificates and transcript signatures.
//!
//! The four messages, their encoders, the transcript hash, the key
//! derivation and the two confirmation ciphertexts are those of
//! `garudanet::join` and `garudanet::pqc_join`. Only the primitives differ:
//! the field that carries the ML-KEM encapsulation key carries the sensor's
//! ephemeral X25519 key, and the field that carries the ML-KEM ciphertext
//! carries the gateway's. The order of checks follows the post-quantum join
//! step for step, so the two can be timed against each other.

use std::collections::BTreeSet;

use garudanet::{
    Digest, Epoch, NodeId,
    crypto::{nonce, open, seal},
    error::{Error, Result},
    join::{
        DeviceCertificate, DeviceRole, JoinConfirmation, JoinParameters, JoinRequest, JoinResponse,
        SessionKeys, confirmation_bytes, derive_session_keys, join_transcript_hash,
    },
    protocol::{AttestationSigner, AttestationVerifier},
};
use zeroize::Zeroize;

use crate::suite::{DhKey, Ed25519Identity, Ed25519Verifier, X25519_PUBLIC_KEY_BYTES};

/// Wire value of the suite field in baseline messages. The reference join
/// implements suite `0x01` only and refuses any other value, so a baseline
/// message can never be taken for a GarudaNet one.
pub const BASELINE_SUITE: u8 = 0x02;

const CONFIRM_EPOCH: Epoch = 0;
const CONFIRM_SEQUENCE: u32 = 0;
const UPLINK: u8 = 0;
const DOWNLINK: u8 = 1;
const FINISHED: &[u8] = b"EPICWSN-v1/finished";
const ROSTER_CONFIRMED: &[u8] = b"EPICWSN-v1/roster-confirmed";

pub fn issue_certificate(
    device_id: NodeId,
    role: DeviceRole,
    valid_from: Epoch,
    valid_until: Epoch,
    identity: &Ed25519Identity,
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

fn identity_matches_certificate(
    identity: &Ed25519Identity,
    certificate: &DeviceCertificate,
) -> Result<()> {
    let verifier = Ed25519Verifier::from_public_key_bytes(&certificate.verifying_key)?;
    let challenge = b"EPICWSN-v1/certificate-key-possession";
    if verifier.verify(challenge, &identity.sign(challenge)) {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

fn x25519_key(bytes: &[u8]) -> Result<[u8; X25519_PUBLIC_KEY_BYTES]> {
    bytes.try_into().map_err(|_| Error::InvalidFrame)
}

pub struct SensorJoin {
    request: JoinRequest,
    ephemeral: DhKey,
}

impl SensorJoin {
    pub fn begin(certificate: DeviceCertificate, nonce_value: [u8; 32]) -> Result<(Self, Vec<u8>)> {
        if certificate.role != DeviceRole::Sensor {
            return Err(Error::Authentication);
        }
        let ephemeral = DhKey::generate()?;
        let request = JoinRequest {
            certificate,
            ephemeral_kem_public_key: ephemeral.public_key().to_vec(),
            nonce: nonce_value,
            requested_suite: BASELINE_SUITE,
        };
        let wire = request.encode()?;
        Ok((Self { request, ephemeral }, wire))
    }

    pub fn handle_response(
        self,
        response_wire: &[u8],
        epoch: Epoch,
        revoked: &BTreeSet<NodeId>,
        provisioning_authority: &impl AttestationVerifier,
        sensor_identity: &Ed25519Identity,
    ) -> Result<(SensorPendingJoin, Vec<u8>)> {
        identity_matches_certificate(sensor_identity, &self.request.certificate)?;
        let response = JoinResponse::decode(response_wire)?;
        if response.parameters.suite_id != BASELINE_SUITE {
            return Err(Error::Downgrade);
        }
        let gateway_verifier =
            Ed25519Verifier::from_public_key_bytes(&response.aggregator_certificate.verifying_key)?;
        // Certificate and transcript signature are checked before the
        // ephemeral secret is used, as in the post-quantum join.
        let transcript = response.authenticate(
            &self.request,
            epoch,
            revoked,
            provisioning_authority,
            &gateway_verifier,
            DeviceRole::Gateway,
        )?;
        let mut shared = self
            .ephemeral
            .agree(&x25519_key(&response.kem_ciphertext)?)?;
        // `self.ephemeral` is dropped, and its secret zeroized, when this
        // function returns: the key is gone before M3 leaves the sensor.
        let keys = derive_session_keys(
            &shared,
            &transcript,
            self.request.certificate.device_id,
            response.aggregator_certificate.device_id,
            response.parameters.cluster.cluster_id,
        );
        shared.zeroize();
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
            },
            confirmation_wire,
        ))
    }
}

pub struct GatewayPendingJoin {
    transcript: Digest,
    sensor_id: NodeId,
    cluster_id: u8,
    keys: SessionKeys,
    sensor_verifier: Ed25519Verifier,
}

pub fn gateway_accept_request(
    request_wire: &[u8],
    epoch: Epoch,
    revoked: &BTreeSet<NodeId>,
    provisioning_authority: &impl AttestationVerifier,
    gateway_certificate: &DeviceCertificate,
    gateway_identity: &Ed25519Identity,
    parameters: JoinParameters,
) -> Result<(GatewayPendingJoin, Vec<u8>)> {
    parameters.validate()?;
    if parameters.suite_id != BASELINE_SUITE {
        return Err(Error::InvalidConfig(
            "the baseline join speaks suite 0x02 only",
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
    let sensor_verifier =
        Ed25519Verifier::from_public_key_bytes(&request.certificate.verifying_key)?;
    let ephemeral = DhKey::generate()?;
    let mut shared = ephemeral.agree(&x25519_key(&request.ephemeral_kem_public_key)?)?;
    let gateway_share = ephemeral.public_key().to_vec();
    let transcript =
        join_transcript_hash(&request, &gateway_share, gateway_certificate, &parameters);
    let mut response = JoinResponse {
        kem_ciphertext: gateway_share,
        aggregator_certificate: gateway_certificate.clone(),
        parameters: parameters.clone(),
        transcript_signature: Vec::new(),
    };
    response.transcript_signature = gateway_identity.sign(&transcript);
    let response_wire = response.encode()?;
    let keys = derive_session_keys(
        &shared,
        &transcript,
        request.certificate.device_id,
        gateway_certificate.device_id,
        parameters.cluster.cluster_id,
    );
    shared.zeroize();
    Ok((
        GatewayPendingJoin {
            transcript,
            sensor_id: request.certificate.device_id,
            cluster_id: parameters.cluster.cluster_id,
            keys,
            sensor_verifier,
        },
        response_wire,
    ))
}

impl GatewayPendingJoin {
    pub fn handle_confirmation(self, confirmation_wire: &[u8]) -> Result<(SessionKeys, Vec<u8>)> {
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
        Ok((self.keys, roster_ack))
    }
}

pub struct SensorPendingJoin {
    transcript: Digest,
    sensor_id: NodeId,
    cluster_id: u8,
    keys: SessionKeys,
}

impl SensorPendingJoin {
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
        Ok(self.keys.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use garudanet::config::ClusterConfig;

    struct Fixture {
        pa: Ed25519Identity,
        gateway: Ed25519Identity,
        gateway_certificate: DeviceCertificate,
        sensor: Ed25519Identity,
        sensor_certificate: DeviceCertificate,
        parameters: JoinParameters,
    }

    fn fixture() -> Fixture {
        let pa = Ed25519Identity::generate().unwrap();
        let gateway = Ed25519Identity::generate().unwrap();
        let sensor = Ed25519Identity::generate().unwrap();
        Fixture {
            gateway_certificate: issue_certificate(
                100,
                DeviceRole::Gateway,
                0,
                10_000,
                &gateway,
                &pa,
            ),
            sensor_certificate: issue_certificate(1, DeviceRole::Sensor, 0, 10_000, &sensor, &pa),
            parameters: JoinParameters {
                cluster: ClusterConfig::default(),
                suite_id: BASELINE_SUITE,
            },
            pa,
            gateway,
            sensor,
        }
    }

    #[test]
    fn both_ends_derive_the_same_link_keys() {
        let f = fixture();
        let revoked = BTreeSet::new();
        let pa = f.pa.verifier();
        let (sensor, m1) = SensorJoin::begin(f.sensor_certificate.clone(), [7; 32]).unwrap();
        let (gateway, m2) = gateway_accept_request(
            &m1,
            1,
            &revoked,
            &pa,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters.clone(),
        )
        .unwrap();
        let (sensor, m3) = sensor
            .handle_response(&m2, 1, &revoked, &pa, &f.sensor)
            .unwrap();
        let (gateway_keys, m4) = gateway.handle_confirmation(&m3).unwrap();
        let sensor_keys = sensor.handle_roster_ack(&m4).unwrap();
        assert_eq!(sensor_keys, gateway_keys);
        assert_ne!(sensor_keys.uplink, sensor_keys.downlink);
    }

    /// The size the article used to compute from parameter sizes: 172 bytes
    /// of identifiers, nonces, parameters, length fields and confirmation
    /// tags, two Ed25519 keys, four Ed25519 signatures and two X25519 keys.
    #[test]
    fn the_four_messages_have_the_computed_size() {
        let f = fixture();
        let revoked = BTreeSet::new();
        let pa = f.pa.verifier();
        let (sensor, m1) = SensorJoin::begin(f.sensor_certificate.clone(), [7; 32]).unwrap();
        let (gateway, m2) = gateway_accept_request(
            &m1,
            1,
            &revoked,
            &pa,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters.clone(),
        )
        .unwrap();
        let (_, m3) = sensor
            .handle_response(&m2, 1, &revoked, &pa, &f.sensor)
            .unwrap();
        let (_, m4) = gateway.handle_confirmation(&m3).unwrap();
        assert_eq!(
            m1.len() + m2.len() + m3.len() + m4.len(),
            172 + 2 * 32 + 4 * 64 + 2 * 32
        );
    }

    #[test]
    fn a_response_signed_by_another_gateway_key_is_refused() {
        let f = fixture();
        let revoked = BTreeSet::new();
        let pa = f.pa.verifier();
        let impostor = Ed25519Identity::generate().unwrap();
        let (sensor, m1) = SensorJoin::begin(f.sensor_certificate.clone(), [7; 32]).unwrap();
        let (_, m2) = gateway_accept_request(
            &m1,
            1,
            &revoked,
            &pa,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters.clone(),
        )
        .unwrap();
        let mut response = JoinResponse::decode(&m2).unwrap();
        response.transcript_signature = impostor.sign(&[0u8; 32]);
        let forged = response.encode().unwrap();
        assert!(matches!(
            sensor.handle_response(&forged, 1, &revoked, &pa, &f.sensor),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn a_substituted_gateway_share_is_refused() {
        let f = fixture();
        let revoked = BTreeSet::new();
        let pa = f.pa.verifier();
        let (sensor, m1) = SensorJoin::begin(f.sensor_certificate.clone(), [7; 32]).unwrap();
        let (_, m2) = gateway_accept_request(
            &m1,
            1,
            &revoked,
            &pa,
            &f.gateway_certificate,
            &f.gateway,
            f.parameters.clone(),
        )
        .unwrap();
        let mut response = JoinResponse::decode(&m2).unwrap();
        response.kem_ciphertext = DhKey::generate().unwrap().public_key().to_vec();
        let forged = response.encode().unwrap();
        assert!(matches!(
            sensor.handle_response(&forged, 1, &revoked, &pa, &f.sensor),
            Err(Error::Authentication)
        ));
    }

    #[test]
    fn the_post_quantum_suite_value_is_refused() {
        let f = fixture();
        let revoked = BTreeSet::new();
        let pa = f.pa.verifier();
        let (_, m1) = SensorJoin::begin(f.sensor_certificate.clone(), [7; 32]).unwrap();
        let parameters = JoinParameters {
            cluster: ClusterConfig::default(),
            suite_id: 0x01,
        };
        assert!(
            gateway_accept_request(
                &m1,
                1,
                &revoked,
                &pa,
                &f.gateway_certificate,
                &f.gateway,
                parameters
            )
            .is_err()
        );
    }
}
