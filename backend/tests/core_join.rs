//! Interoperability of the allocation-free sensor join in `garudanet-core`
//! with the host gateway.
//!
//! The core state machine runs against host adapters for the protected key
//! store and the ML-DSA operations. Every object it emits is consumed by the
//! unmodified host gateway, and every object the gateway emits is fragmented,
//! reassembled in the core's fixed buffer, and parsed in place. This shows
//! that the embedded core holds and completes a full M1-M4 join. It is host
//! evidence of protocol logic and buffer sizing, not a hardware measurement.

#![cfg(feature = "pqc")]

use std::collections::{BTreeMap, BTreeSet};

use garudanet::{
    config::ClusterConfig,
    crypto::{AeadKey, open, seal},
    error::Error as HostError,
    fragment::fragment,
    frame::{MessageType, open_frame},
    join::{
        DeviceCertificate, DeviceRole, JoinParameters, JoinRequest, JoinResponse,
        derive_session_keys,
    },
    merkle::{
        KeyCommitment, MerkleAnchor, MerkleAnchors, MerkleTree, SignedAnchor, certificate_leaf,
        cluster_proof, empty_leaf, issue_clustered_certificates, issue_merkle_certificates,
        subtree_root,
    },
    pqc::{
        MlDsa44Identity, MlDsa44Verifier, MlDsa65Identity, MlDsa65Verifier, MlKem512Decapsulator,
    },
    pqc_join::{
        GatewayPendingJoin, gateway_accept_request, issue_ml_dsa_certificate, unissued_certificate,
    },
    protocol::{AttestationSigner, AttestationVerifier},
};
use garudanet_core::{
    Authority, CertificateView, Digest, Error, FRAGMENT_BYTES, FrameHeader, JOIN_ROSTER_ACK_BYTES,
    JoinObjectBuffer, JoinSignatures, JoinState, JoinTrust, KEY_COMMITMENT_BYTES, KeyHandle,
    LinkKeyHandles, MAX_JOIN_CONFIRMATION_BYTES, MAX_JOIN_FRAGMENTS, MAX_JOIN_REQUEST_BYTES,
    MAX_JOIN_RESPONSE_BYTES, ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES, ProtectedKemStore, ProtectedKeyStore,
    ROLE_GATEWAY, ROLE_SENSOR, Result, SensorJoin,
};

const SENSOR_ID: u16 = 7;
const GATEWAY_ID: u16 = 100;
const EPOCH: u32 = 1;
const SUITE: u8 = 0x01;

/// Host stand-in for a TrustZone or secure-element key store. Keys are
/// addressed by opaque handles and never returned to the caller.
#[derive(Default)]
struct HostStore {
    next: KeyHandle,
    ephemeral: BTreeMap<KeyHandle, MlKem512Decapsulator>,
    keys: BTreeMap<KeyHandle, AeadKey>,
    erased: BTreeSet<KeyHandle>,
}

impl HostStore {
    fn allocate(&mut self) -> KeyHandle {
        self.next += 1;
        self.next
    }
}

impl ProtectedKeyStore for HostStore {
    fn seal(
        &mut self,
        key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize> {
        let key = self.keys.get(&key).ok_or(Error::Authentication)?;
        let sealed = seal(key, nonce, aad, plaintext).map_err(|_| Error::Authentication)?;
        output
            .get_mut(..sealed.len())
            .ok_or(Error::Capacity)?
            .copy_from_slice(&sealed);
        Ok(sealed.len())
    }

    fn open(
        &mut self,
        key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize> {
        let key = self.keys.get(&key).ok_or(Error::Authentication)?;
        let opened = open(key, nonce, aad, ciphertext).map_err(|_| Error::Authentication)?;
        output
            .get_mut(..opened.len())
            .ok_or(Error::Capacity)?
            .copy_from_slice(&opened);
        Ok(opened.len())
    }

    fn erase(&mut self, key: KeyHandle) -> Result<()> {
        if let Some(mut decapsulator) = self.ephemeral.remove(&key) {
            decapsulator.erase().map_err(|_| Error::KeyErasure)?;
        }
        self.keys.remove(&key);
        self.erased.insert(key);
        Ok(())
    }

    fn is_erased(&self, key: KeyHandle) -> Result<bool> {
        Ok(self.erased.contains(&key))
    }
}

impl ProtectedKemStore for HostStore {
    fn generate_ml_kem512_ephemeral(
        &mut self,
        public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
    ) -> Result<KeyHandle> {
        let decapsulator = MlKem512Decapsulator::generate();
        public_key.copy_from_slice(
            &decapsulator
                .public_key_bytes()
                .map_err(|_| Error::InvalidState)?,
        );
        let handle = self.allocate();
        self.ephemeral.insert(handle, decapsulator);
        Ok(handle)
    }

    fn decapsulate_and_derive_link_keys(
        &mut self,
        ephemeral_key: KeyHandle,
        ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
        transcript: &Digest,
        sensor: u16,
        gateway: u16,
        cluster: u8,
    ) -> Result<LinkKeyHandles> {
        let decapsulator = self
            .ephemeral
            .get_mut(&ephemeral_key)
            .ok_or(Error::InvalidState)?;
        let secret = decapsulator
            .decapsulate_and_erase(ciphertext)
            .map_err(|_| Error::Authentication)?;
        let keys = derive_session_keys(secret.as_bytes(), transcript, sensor, gateway, cluster);
        let handles = LinkKeyHandles {
            uplink: self.allocate(),
            downlink: self.allocate(),
        };
        self.keys.insert(handles.uplink, keys.uplink);
        self.keys.insert(handles.downlink, keys.downlink);
        Ok(handles)
    }
}

/// Host stand-in for the device's ML-DSA service.
struct HostSignatures {
    identity: MlDsa44Identity,
}

impl JoinSignatures for HostSignatures {
    fn verify(&mut self, verifying_key: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<()> {
        let message = message.concat();
        let valid = match verifying_key.len() {
            ML_DSA_65_PUBLIC_KEY_BYTES => MlDsa65Verifier::from_public_key_bytes(verifying_key)
                .map(|verifier| verifier.verify(&message, signature)),
            ML_DSA_44_PUBLIC_KEY_BYTES => MlDsa44Verifier::from_public_key_bytes(verifying_key)
                .map(|verifier| verifier.verify(&message, signature)),
            _ => Ok(false),
        };
        if valid == Ok(true) {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }

    fn sign(&mut self, message: &[&[u8]], output: &mut [u8]) -> Result<usize> {
        let signature = self.identity.sign(&message.concat());
        output
            .get_mut(..signature.len())
            .ok_or(Error::Capacity)?
            .copy_from_slice(&signature);
        Ok(signature.len())
    }
}

struct Fixture {
    authority: MlDsa65Identity,
    authority_key: Vec<u8>,
    gateway: MlDsa65Identity,
    gateway_certificate: DeviceCertificate,
    sensor_certificate: Vec<u8>,
    signatures: HostSignatures,
    store: HostStore,
}

fn fixture() -> Fixture {
    let authority = MlDsa65Identity::generate();
    let gateway = MlDsa65Identity::generate();
    let sensor = MlDsa44Identity::generate();
    let gateway_certificate = issue_ml_dsa_certificate(
        GATEWAY_ID,
        DeviceRole::Gateway,
        0,
        10_000,
        &gateway,
        &authority,
    );
    let sensor_certificate = issue_ml_dsa_certificate(
        SENSOR_ID,
        DeviceRole::Sensor,
        0,
        10_000,
        &sensor,
        &authority,
    )
    .encode()
    .unwrap();
    Fixture {
        authority_key: authority.public_key_bytes(),
        authority,
        gateway,
        gateway_certificate,
        sensor_certificate,
        signatures: HostSignatures { identity: sensor },
        store: HostStore::default(),
    }
}

fn parameters() -> JoinParameters {
    JoinParameters {
        cluster: ClusterConfig::default(),
        suite_id: SUITE,
    }
}

/// Sends M1 from the core to the host gateway and returns the gateway state
/// and M2.
fn exchange_request(
    f: &Fixture,
    join: &SensorJoin<'_>,
    revoked: &BTreeSet<u16>,
) -> (GatewayPendingJoin, Vec<u8>) {
    let mut request = [0u8; MAX_JOIN_REQUEST_BYTES];
    let len = join.write_request(&mut request).unwrap();
    assert_eq!(len, MAX_JOIN_REQUEST_BYTES - KEY_COMMITMENT_BYTES);
    // The host decodes the core's M1 without loss.
    let decoded = JoinRequest::decode(&request[..len]).unwrap();
    assert_eq!(decoded.certificate.device_id, SENSOR_ID);
    assert_eq!(decoded.encode().unwrap(), &request[..len]);
    gateway_accept_request(
        &request[..len],
        EPOCH,
        revoked,
        &f.authority.verifier(),
        &f.gateway_certificate,
        &f.gateway,
        parameters(),
    )
    .unwrap()
}

/// Fragments an object on the host and reassembles it, out of order, in the
/// core's fixed join buffer.
fn reassemble<'b>(buffer: &'b mut JoinObjectBuffer, object: &[u8]) -> &'b [u8] {
    let (digest, mut fragments) = fragment(2, object).unwrap();
    assert!(fragments.len() <= MAX_JOIN_FRAGMENTS);
    buffer
        .begin(2, object.len() as u16, digest)
        .expect("join object fits the core buffer");
    fragments.reverse();
    for piece in &fragments {
        assert!(piece.bytes.len() <= FRAGMENT_BYTES);
        buffer
            .push(piece.object_id, piece.offset, piece.total, &piece.bytes)
            .unwrap();
    }
    buffer.finish().unwrap()
}

#[test]
fn core_sensor_completes_a_join_with_the_host_gateway() {
    let mut f = fixture();
    let certificate = f.sensor_certificate.clone();
    let mut join = SensorJoin::begin(&mut f.store, &certificate, SUITE, [0x5a; 32]).unwrap();
    assert_eq!(join.sensor_id(), SENSOR_ID);

    let (pending, response) = exchange_request(&f, &join, &BTreeSet::new());
    // M2 is the object the previous 2,048-byte core buffers could not hold.
    assert_eq!(response.len(), 9_374);
    assert_eq!(response.len(), MAX_JOIN_RESPONSE_BYTES);
    assert_eq!(response.len().div_ceil(FRAGMENT_BYTES), MAX_JOIN_FRAGMENTS);

    let mut buffer = Box::new(JoinObjectBuffer::new());
    let reassembled = reassemble(&mut buffer, &response);
    assert_eq!(reassembled, &response[..]);

    let mut confirmation = [0u8; MAX_JOIN_CONFIRMATION_BYTES];
    let confirmation_len = join
        .handle_response(
            &mut f.store,
            &mut f.signatures,
            reassembled,
            &JoinTrust {
                epoch: EPOCH,
                revoked: &[],
                authority: Authority::MlDsa(&f.authority_key),
            },
            &mut confirmation,
        )
        .unwrap();
    assert_eq!(confirmation_len, MAX_JOIN_CONFIRMATION_BYTES);
    assert_eq!(join.state(), JoinState::AwaitingRosterAck);
    // The ephemeral ML-KEM key (handle 1) was erased before M3 existed.
    assert!(f.store.is_erased(1).unwrap());
    assert!(f.store.ephemeral.is_empty());

    let (established, roster_ack) = pending
        .handle_confirmation(&confirmation[..confirmation_len])
        .unwrap();
    assert_eq!(roster_ack.len(), JOIN_ROSTER_ACK_BYTES);
    let links = join.handle_roster_ack(&mut f.store, &roster_ack).unwrap();
    assert_eq!(join.state(), JoinState::Established);

    // Both sides hold the same transcript and directional keys.
    assert_eq!(join.transcript(), &established.evidence.transcript);
    assert_eq!(f.store.keys[&links.uplink], established.keys.uplink);
    assert_eq!(f.store.keys[&links.downlink], established.keys.downlink);
    assert_ne!(established.keys.uplink, established.keys.downlink);

    // A data frame sealed through the core's key handle opens at the gateway.
    let header = FrameHeader {
        version: FrameHeader::VERSION,
        message_type: MessageType::Data as u8,
        cluster: 1,
        source: SENSOR_ID,
        epoch: EPOCH,
        sequence: 1,
    };
    let encoded = header.encode();
    let mut frame = [0u8; 64];
    frame[..encoded.len()].copy_from_slice(&encoded);
    let sealed = f
        .store
        .seal(
            links.uplink,
            &header.nonce(0),
            &encoded,
            b"reading",
            &mut frame[encoded.len()..],
        )
        .unwrap();
    let (opened, plaintext) = open_frame(
        &frame[..encoded.len() + sealed],
        0,
        &established.keys.uplink,
    )
    .unwrap();
    assert_eq!(opened.source, SENSOR_ID);
    assert_eq!(plaintext, b"reading");
}

/// Runs a join up to M2 and returns everything needed to attack it.
fn join_to_response(f: &mut Fixture) -> (SensorJoin<'static>, GatewayPendingJoin, Vec<u8>) {
    let certificate: &'static [u8] = Box::leak(f.sensor_certificate.clone().into_boxed_slice());
    let join = SensorJoin::begin(&mut f.store, certificate, SUITE, [0x11; 32]).unwrap();
    let (pending, response) = exchange_request(f, &join, &BTreeSet::new());
    (join, pending, response)
}

fn expect_rejection(
    f: &mut Fixture,
    join: &mut SensorJoin<'_>,
    response: &[u8],
    epoch: u32,
    revoked: &[u16],
    expected: Error,
) {
    let mut confirmation = [0xaau8; MAX_JOIN_CONFIRMATION_BYTES];
    let authority_key = f.authority_key.clone();
    let trust = JoinTrust {
        epoch,
        revoked,
        authority: Authority::MlDsa(&authority_key),
    };
    assert_eq!(
        join.handle_response(
            &mut f.store,
            &mut f.signatures,
            response,
            &trust,
            &mut confirmation,
        ),
        Err(expected)
    );
    // Fail closed: no M3, no link keys, and the ephemeral key is gone.
    assert_eq!(join.state(), JoinState::Failed);
    assert!(confirmation.iter().all(|byte| *byte == 0));
    assert!(f.store.keys.is_empty());
    assert!(f.store.ephemeral.is_empty());
    assert!(f.store.is_erased(1).unwrap());
    assert_eq!(
        join.handle_response(
            &mut f.store,
            &mut f.signatures,
            response,
            &trust,
            &mut confirmation,
        ),
        Err(Error::InvalidState)
    );
}

#[test]
fn tampered_transcript_signature_is_rejected_and_the_key_erased() {
    let mut f = fixture();
    let (mut join, _pending, mut response) = join_to_response(&mut f);
    *response.last_mut().unwrap() ^= 1;
    expect_rejection(
        &mut f,
        &mut join,
        &response,
        EPOCH,
        &[],
        Error::Authentication,
    );
}

#[test]
fn tampered_ciphertext_breaks_the_transcript_signature() {
    let mut f = fixture();
    let (mut join, _pending, mut response) = join_to_response(&mut f);
    response[10] ^= 1;
    expect_rejection(
        &mut f,
        &mut join,
        &response,
        EPOCH,
        &[],
        Error::Authentication,
    );
}

#[test]
fn revoked_expired_or_substituted_gateway_is_rejected() {
    let mut f = fixture();
    let (mut join, _pending, response) = join_to_response(&mut f);
    expect_rejection(
        &mut f,
        &mut join,
        &response,
        EPOCH,
        &[GATEWAY_ID],
        Error::Authentication,
    );

    let mut f = fixture();
    let (mut join, _pending, response) = join_to_response(&mut f);
    expect_rejection(
        &mut f,
        &mut join,
        &response,
        10_001,
        &[],
        Error::Authentication,
    );

    // A gateway certified by another authority.
    let mut f = fixture();
    let (mut join, _pending, response) = join_to_response(&mut f);
    f.authority_key = MlDsa65Identity::generate().public_key_bytes();
    expect_rejection(
        &mut f,
        &mut join,
        &response,
        EPOCH,
        &[],
        Error::Authentication,
    );

    // A sensor certificate presented in the gateway role.
    let mut f = fixture();
    let (mut join, _pending, response) = join_to_response(&mut f);
    let mut decoded = JoinResponse::decode(&response).unwrap();
    decoded.aggregator_certificate = DeviceCertificate::decode(&f.sensor_certificate).unwrap();
    expect_rejection(
        &mut f,
        &mut join,
        &decoded.encode().unwrap(),
        EPOCH,
        &[],
        Error::Authentication,
    );
}

#[test]
fn response_for_another_session_is_rejected() {
    let mut f = fixture();
    let (mut join, _pending, _response) = join_to_response(&mut f);
    // A genuine M2 from the same gateway, but answering a different M1.
    let other_certificate = f.sensor_certificate.clone();
    let mut other_store = HostStore::default();
    let other = SensorJoin::begin(&mut other_store, &other_certificate, SUITE, [0x22; 32]).unwrap();
    let (_other_pending, other_response) = exchange_request(&f, &other, &BTreeSet::new());
    expect_rejection(
        &mut f,
        &mut join,
        &other_response,
        EPOCH,
        &[],
        Error::Authentication,
    );
}

#[test]
fn non_normative_suite_and_malformed_objects_are_rejected() {
    let mut f = fixture();
    let (mut join, _pending, response) = join_to_response(&mut f);
    let mut decoded = JoinResponse::decode(&response).unwrap();
    decoded.parameters.suite_id = 0x02;
    expect_rejection(
        &mut f,
        &mut join,
        &decoded.encode().unwrap(),
        EPOCH,
        &[],
        Error::InvalidConfiguration,
    );

    let mut f = fixture();
    let (mut join, _pending, response) = join_to_response(&mut f);
    expect_rejection(
        &mut f,
        &mut join,
        &response[..response.len() - 1],
        EPOCH,
        &[],
        Error::Malformed,
    );

    let mut f = fixture();
    let (mut join, _pending, mut response) = join_to_response(&mut f);
    response.push(0);
    expect_rejection(&mut f, &mut join, &response, EPOCH, &[], Error::Capacity);
}

#[test]
fn forged_roster_ack_is_rejected_and_link_keys_are_erased() {
    let mut f = fixture();
    let (mut join, pending, response) = join_to_response(&mut f);
    let mut confirmation = [0u8; MAX_JOIN_CONFIRMATION_BYTES];
    let authority_key = f.authority_key.clone();
    let len = join
        .handle_response(
            &mut f.store,
            &mut f.signatures,
            &response,
            &JoinTrust {
                epoch: EPOCH,
                revoked: &[],
                authority: Authority::MlDsa(&authority_key),
            },
            &mut confirmation,
        )
        .unwrap();
    let (_established, mut roster_ack) = pending.handle_confirmation(&confirmation[..len]).unwrap();
    roster_ack[0] ^= 1;
    assert_eq!(
        join.handle_roster_ack(&mut f.store, &roster_ack),
        Err(Error::Authentication)
    );
    assert_eq!(join.state(), JoinState::Failed);
    assert!(f.store.keys.is_empty());
}

#[test]
fn gateway_rejects_a_confirmation_the_core_did_not_produce() {
    let mut f = fixture();
    let (mut join, pending, response) = join_to_response(&mut f);
    let mut confirmation = [0u8; MAX_JOIN_CONFIRMATION_BYTES];
    let authority_key = f.authority_key.clone();
    let len = join
        .handle_response(
            &mut f.store,
            &mut f.signatures,
            &response,
            &JoinTrust {
                epoch: EPOCH,
                revoked: &[],
                authority: Authority::MlDsa(&authority_key),
            },
            &mut confirmation,
        )
        .unwrap();
    confirmation[len - 1] ^= 1;
    assert!(matches!(
        pending.handle_confirmation(&confirmation[..len]),
        Err(HostError::Authentication)
    ));
}

#[test]
fn aborted_join_erases_the_ephemeral_key() {
    let mut f = fixture();
    let certificate = f.sensor_certificate.clone();
    let mut join = SensorJoin::begin(&mut f.store, &certificate, SUITE, [0x33; 32]).unwrap();
    assert_eq!(f.store.ephemeral.len(), 1);
    join.abort(&mut f.store).unwrap();
    assert!(f.store.ephemeral.is_empty());
    assert!(f.store.is_erased(1).unwrap());
    assert_eq!(join.state(), JoinState::Failed);
}

#[test]
fn oversized_object_is_refused_before_any_fragment_is_stored() {
    let mut buffer = Box::new(JoinObjectBuffer::new());
    assert_eq!(
        buffer.begin(2, (MAX_JOIN_RESPONSE_BYTES + 1) as u16, [0; 32]),
        Err(Error::Capacity)
    );
    assert_eq!(buffer.push(2, 0, 64, &[0; 64]), Err(Error::InvalidState));
}

#[test]
fn only_a_sensor_certificate_can_start_a_join() {
    let f = fixture();
    let mut store = HostStore::default();
    let gateway_certificate = f.gateway_certificate.encode().unwrap();
    assert!(matches!(
        SensorJoin::begin(&mut store, &gateway_certificate, SUITE, [0; 32]),
        Err(Error::Authentication)
    ));
    assert!(store.ephemeral.is_empty());
}

/// A batch certified under one Merkle anchor: the gateway, the sensor under
/// test with a commitment to its generation keys, and other devices.
struct MerkleFixture {
    anchor: MerkleAnchor,
    gateway: MlDsa65Identity,
    gateway_certificate: DeviceCertificate,
    sensor_certificate: Vec<u8>,
    signatures: HostSignatures,
    store: HostStore,
}

const ANCHOR_HEIGHT: u8 = 10;

fn merkle_fixture() -> MerkleFixture {
    let gateway = MlDsa65Identity::generate();
    let sensor = MlDsa44Identity::generate();
    let commitment = KeyCommitment {
        first_generation: 1,
        height: 8,
        root: [0x3c; 32],
    };
    let mut batch = vec![
        unissued_certificate(GATEWAY_ID, DeviceRole::Gateway, 0, 10_000, &gateway, None),
        unissued_certificate(
            1,
            DeviceRole::Sensor,
            0,
            10_000,
            &MlDsa44Identity::generate(),
            None,
        ),
        unissued_certificate(
            SENSOR_ID,
            DeviceRole::Sensor,
            0,
            10_000,
            &sensor,
            Some(commitment),
        ),
    ];
    let anchor = issue_merkle_certificates(ANCHOR_HEIGHT, &mut batch).unwrap();
    MerkleFixture {
        anchor,
        gateway,
        gateway_certificate: batch[0].clone(),
        sensor_certificate: batch[2].encode().unwrap(),
        signatures: HostSignatures { identity: sensor },
        store: HostStore::default(),
    }
}

fn core_anchor(anchor: &MerkleAnchor) -> garudanet_core::MerkleAnchor {
    garudanet_core::MerkleAnchor::parse(&anchor.encode()).unwrap()
}

/// Runs M1 to M3 between the core sensor and the host gateway, both judging
/// certificates by `host_anchor` and `core_authority`.
fn merkle_join(
    f: &mut MerkleFixture,
    core_authority: Authority<'_>,
) -> Result<(usize, usize, usize, Digest, Digest)> {
    let certificate = f.sensor_certificate.clone();
    let mut join = SensorJoin::begin(&mut f.store, &certificate, SUITE, [0x5a; 32]).unwrap();
    let mut request = [0u8; MAX_JOIN_REQUEST_BYTES];
    let request_len = join.write_request(&mut request).unwrap();
    let decoded = JoinRequest::decode(&request[..request_len]).unwrap();
    assert_eq!(decoded.encode().unwrap(), &request[..request_len]);
    let (pending, response) = gateway_accept_request(
        &request[..request_len],
        EPOCH,
        &BTreeSet::new(),
        &f.anchor,
        &f.gateway_certificate,
        &f.gateway,
        parameters(),
    )
    .unwrap();
    let mut buffer = Box::new(JoinObjectBuffer::new());
    let reassembled = reassemble(&mut buffer, &response);
    let mut confirmation = [0u8; MAX_JOIN_CONFIRMATION_BYTES];
    let confirmation_len = join.handle_response(
        &mut f.store,
        &mut f.signatures,
        reassembled,
        &JoinTrust {
            epoch: EPOCH,
            revoked: &[],
            authority: core_authority,
        },
        &mut confirmation,
    )?;
    let (established, roster_ack) = pending
        .handle_confirmation(&confirmation[..confirmation_len])
        .unwrap();
    let links = join.handle_roster_ack(&mut f.store, &roster_ack).unwrap();
    assert_eq!(join.state(), JoinState::Established);
    assert_eq!(f.store.keys[&links.uplink], established.keys.uplink);
    assert_eq!(f.store.keys[&links.downlink], established.keys.downlink);
    Ok((
        request_len,
        response.len(),
        confirmation_len,
        *join.transcript(),
        established.evidence.transcript,
    ))
}

/// The join under a Merkle anchor: both certificates carry an inclusion
/// proof where they carried an ML-DSA-65 signature, the sensor's also
/// carries a key commitment, and the core and the host hash the same
/// transcript.
#[test]
fn core_sensor_joins_the_host_gateway_under_a_merkle_anchor() {
    let mut f = merkle_fixture();
    let anchor = core_anchor(&f.anchor);
    let (request, response, confirmation, core_transcript, host_transcript) =
        merkle_join(&mut f, Authority::Merkle(&[anchor])).unwrap();
    assert_eq!(core_transcript, host_transcript);
    let proof = 2 + usize::from(ANCHOR_HEIGHT) * 32;
    assert_eq!(proof, 322);
    // M1 and M2 each lose a 3,309-byte signature and gain a 322-byte proof;
    // M1 also gains the 37-byte commitment. M3 is unchanged.
    assert_eq!(request, 5_475 - 3_309 + proof + KEY_COMMITMENT_BYTES);
    assert_eq!(response, 9_374 - 3_309 + proof);
    assert_eq!(confirmation, MAX_JOIN_CONFIRMATION_BYTES);
    assert_eq!((request, response), (2_525, 6_387));
}

#[test]
fn the_core_refuses_a_gateway_certificate_its_anchor_does_not_cover() {
    // The anchor of another batch.
    let mut f = merkle_fixture();
    let other = merkle_fixture();
    assert_ne!(other.anchor.root, f.anchor.root);
    assert_eq!(
        merkle_join(&mut f, Authority::Merkle(&[core_anchor(&other.anchor)])).err(),
        Some(Error::Authentication)
    );
    // The right root at another height.
    let mut f = merkle_fixture();
    let mut taller = core_anchor(&f.anchor);
    taller.height += 1;
    assert_eq!(
        merkle_join(&mut f, Authority::Merkle(&[taller])).err(),
        Some(Error::Authentication)
    );
    // A device provisioned with the authority's key accepts no proof.
    let mut f = merkle_fixture();
    let key = MlDsa65Identity::generate().public_key_bytes();
    assert_eq!(
        merkle_join(&mut f, Authority::MlDsa(&key)).err(),
        Some(Error::Authentication)
    );
    // And a device provisioned with an anchor accepts no signature.
    let mut signed = fixture();
    let certificate = signed.sensor_certificate.clone();
    let mut join = SensorJoin::begin(&mut signed.store, &certificate, SUITE, [1; 32]).unwrap();
    let (_, response) = exchange_request(&signed, &join, &BTreeSet::new());
    let mut confirmation = [0u8; MAX_JOIN_CONFIRMATION_BYTES];
    assert_eq!(
        join.handle_response(
            &mut signed.store,
            &mut signed.signatures,
            &response,
            &JoinTrust {
                epoch: EPOCH,
                revoked: &[],
                authority: Authority::Merkle(&[core_anchor(&f.anchor)]),
            },
            &mut confirmation,
        ),
        Err(Error::Authentication)
    );
}

/// The anchor of a later batch reaches a device under one ML-DSA-65
/// signature of the authority. The core and the host accept the same
/// announcement and refuse the same changes to it.
#[test]
fn the_core_accepts_a_signed_anchor_as_the_host_does() {
    let authority = MlDsa65Identity::generate();
    let authority_key = authority.public_key_bytes();
    let mut f = merkle_fixture();
    let signed = SignedAnchor::sign(3, f.anchor, &authority);
    assert_eq!(signed.verify(&authority.verifier()).unwrap(), f.anchor);
    let wire = signed.encode().unwrap();
    assert_eq!(wire.len(), 4 + 33 + 2 + 3_309);
    let (batch, anchor) =
        garudanet_core::verify_signed_anchor(&authority_key, &wire, &mut f.signatures).unwrap();
    assert_eq!(batch, 3);
    assert_eq!(anchor, core_anchor(&f.anchor));
    // The anchor it yields is one the join accepts.
    merkle_join(&mut f, Authority::Merkle(&[anchor])).unwrap();
    // A device that holds no anchor accepts nothing.
    let mut f = merkle_fixture();
    assert_eq!(
        merkle_join(&mut f, Authority::Merkle(&[])).err(),
        Some(Error::Authentication)
    );
    // Batch number, height, root, both bytes of the declared signature
    // length, and the signature.
    for at in [0usize, 4, 5, 36, 37, 38, 39, wire.len() - 1] {
        let mut changed = wire.clone();
        changed[at] ^= 1;
        assert!(
            garudanet_core::verify_signed_anchor(&authority_key, &changed, &mut f.signatures)
                .is_err(),
            "byte {at}"
        );
        assert!(
            SignedAnchor::decode(&changed)
                .and_then(|signed| signed.verify(&authority.verifier()))
                .is_err(),
            "byte {at}"
        );
    }
    let other = MlDsa65Identity::generate().public_key_bytes();
    assert_eq!(
        garudanet_core::verify_signed_anchor(&other, &wire, &mut f.signatures).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        garudanet_core::verify_signed_anchor(&authority_key, &wire[..38], &mut f.signatures).err(),
        Some(Error::Malformed)
    );
    let mut longer = wire.clone();
    longer.push(0);
    assert_eq!(
        garudanet_core::verify_signed_anchor(&authority_key, &longer, &mut f.signatures).err(),
        Some(Error::Malformed)
    );
    assert!(SignedAnchor::decode(&longer).is_err());
    // An anchor of an impossible height is refused although the authority
    // signed it.
    for height in [0u8, 17] {
        let void = MerkleAnchor {
            height,
            root: f.anchor.root,
        };
        let signed = SignedAnchor::sign(4, void, &authority);
        assert_eq!(
            garudanet_core::verify_signed_anchor(
                &authority_key,
                &signed.encode().unwrap(),
                &mut f.signatures
            )
            .err(),
            Some(Error::Malformed)
        );
        assert!(signed.verify(&authority.verifier()).is_err());
    }
}

/// Host and core verdicts on one encoded sensor certificate.
fn verdicts(
    wire: &[u8],
    host_authority: &impl AttestationVerifier,
    core_authority: &Authority<'_>,
    signatures: &mut HostSignatures,
) -> (bool, bool) {
    let host = DeviceCertificate::decode(wire)
        .and_then(|certificate| {
            certificate.verify(DeviceRole::Sensor, EPOCH, &BTreeSet::new(), host_authority)
        })
        .is_ok();
    let core = CertificateView::parse(wire)
        .and_then(|view| view.verify(ROLE_SENSOR, EPOCH, &[], core_authority, signatures))
        .is_ok();
    (host, core)
}

/// A sensor certificate that carries a key commitment is judged alike by
/// the core and the host, under an anchor and under the authority's key:
/// every byte of it is certified, the commitment cannot be removed, added
/// or moved to another role, and nothing may follow it.
#[test]
fn the_core_judges_a_committed_certificate_as_the_host_does() {
    let mut f = merkle_fixture();
    let anchors = [core_anchor(&f.anchor)];
    let anchor = Authority::Merkle(&anchors);
    let wire = f.sensor_certificate.clone();
    let commitment_at = wire.len() - KEY_COMMITMENT_BYTES;
    assert_eq!(
        verdicts(&wire, &f.anchor, &anchor, &mut f.signatures),
        (true, true)
    );
    for at in 0..wire.len() {
        let mut changed = wire.clone();
        changed[at] ^= 0x04;
        assert_eq!(
            verdicts(&changed, &f.anchor, &anchor, &mut f.signatures),
            (false, false),
            "byte {at}"
        );
    }
    let mut longer = wire.clone();
    longer.push(0);
    let mut as_gateway = wire.clone();
    as_gateway[2] = ROLE_GATEWAY;
    for changed in [
        // Nothing follows the commitment, and none of it may be missing.
        longer,
        wire[..wire.len() - 1].to_vec(),
        // The commitment removed.
        wire[..commitment_at].to_vec(),
        // The same certificate presented for another role.
        as_gateway.clone(),
    ] {
        assert_eq!(
            verdicts(&changed, &f.anchor, &anchor, &mut f.signatures),
            (false, false)
        );
    }
    // The role is refused where the certificate is parsed, whatever the
    // authority certified.
    assert_eq!(
        CertificateView::parse(&as_gateway).err(),
        Some(Error::Malformed)
    );
    assert!(DeviceCertificate::decode(&as_gateway).is_err());
    assert_eq!(
        CertificateView::parse(&wire).unwrap().key_commitment,
        Some(garudanet_core::KeyCommitment::parse(&wire[commitment_at..]).unwrap())
    );

    // The same under the authority's ML-DSA-65 key, and a commitment added
    // to a certificate that was certified without one.
    let authority = MlDsa65Identity::generate();
    let authority_key = authority.public_key_bytes();
    let key = Authority::MlDsa(&authority_key);
    let sensor = MlDsa44Identity::generate();
    let commitment = KeyCommitment {
        first_generation: 1,
        height: 8,
        root: [0x3c; 32],
    };
    let mut with = unissued_certificate(
        SENSOR_ID,
        DeviceRole::Sensor,
        0,
        10_000,
        &sensor,
        Some(commitment),
    );
    with.issue(&authority);
    let mut without = unissued_certificate(SENSOR_ID, DeviceRole::Sensor, 0, 10_000, &sensor, None);
    without.issue(&authority);
    let host_key = authority.verifier();
    let with = with.encode().unwrap();
    let without = without.encode().unwrap();
    assert_eq!(
        verdicts(&with, &host_key, &key, &mut f.signatures),
        (true, true)
    );
    assert_eq!(
        verdicts(&without, &host_key, &key, &mut f.signatures),
        (true, true)
    );
    for at in with.len() - KEY_COMMITMENT_BYTES..with.len() {
        let mut changed = with.clone();
        changed[at] ^= 1;
        assert_eq!(
            verdicts(&changed, &host_key, &key, &mut f.signatures),
            (false, false),
            "byte {at}"
        );
    }
    let mut added = without.clone();
    added.extend_from_slice(&commitment.encode());
    assert_eq!(
        verdicts(&added, &host_key, &key, &mut f.signatures),
        (false, false)
    );
    assert_eq!(
        verdicts(
            &with[..with.len() - KEY_COMMITMENT_BYTES],
            &host_key,
            &key,
            &mut f.signatures
        ),
        (false, false)
    );
    // Each kind of authority refuses the other's evidence.
    assert_eq!(
        verdicts(&with, &f.anchor, &anchor, &mut f.signatures),
        (false, false)
    );
    assert_eq!(
        verdicts(&wire, &host_key, &key, &mut f.signatures),
        (false, false)
    );
}

/// A network certified in two batches. The gateway is of the first and the
/// sensor of a later one, whose anchor reached the devices under the
/// authority's signature. A device that holds both anchors completes the
/// join, core and host on one transcript; one that holds only the first
/// refuses the sensor, and one that holds only the second the gateway.
#[test]
fn a_sensor_of_a_later_batch_joins_under_a_signed_anchor() {
    let authority = MlDsa65Identity::generate();
    let authority_key = authority.public_key_bytes();
    let first = merkle_fixture();
    let mut second = merkle_fixture();
    // The gateway keeps its certificate of the first batch.
    second.gateway = first.gateway;
    second.gateway_certificate = first.gateway_certificate.clone();
    let announced = SignedAnchor::sign(2, second.anchor, &authority)
        .encode()
        .unwrap();
    let (batch, later) =
        garudanet_core::verify_signed_anchor(&authority_key, &announced, &mut second.signatures)
            .unwrap();
    assert_eq!(batch, 2);
    let both = [core_anchor(&first.anchor), later];
    let host_both = MerkleAnchors(vec![first.anchor, second.anchor]);

    let certificate = second.sensor_certificate.clone();
    let run = |f: &mut MerkleFixture,
               host: &MerkleAnchors,
               core: &[garudanet_core::MerkleAnchor]| {
        let mut join = SensorJoin::begin(&mut f.store, &certificate, SUITE, [0x5a; 32]).unwrap();
        let mut request = [0u8; MAX_JOIN_REQUEST_BYTES];
        let len = join.write_request(&mut request).unwrap();
        let (pending, response) = gateway_accept_request(
            &request[..len],
            EPOCH,
            &BTreeSet::new(),
            host,
            &f.gateway_certificate,
            &f.gateway,
            parameters(),
        )
        .map_err(|_| Error::Authentication)?;
        let mut confirmation = [0u8; MAX_JOIN_CONFIRMATION_BYTES];
        let confirmation_len = join.handle_response(
            &mut f.store,
            &mut f.signatures,
            &response,
            &JoinTrust {
                epoch: EPOCH,
                revoked: &[],
                authority: Authority::Merkle(core),
            },
            &mut confirmation,
        )?;
        let (established, _) = pending
            .handle_confirmation(&confirmation[..confirmation_len])
            .unwrap();
        assert_eq!(join.transcript(), &established.evidence.transcript);
        Ok::<(), Error>(())
    };
    run(&mut second, &host_both, &both).unwrap();
    // The gateway holds only the first anchor: it refuses the sensor.
    assert_eq!(
        run(&mut second, &MerkleAnchors(vec![first.anchor]), &both),
        Err(Error::Authentication)
    );
    // The sensor holds only the later anchor: it refuses the gateway.
    assert_eq!(
        run(&mut second, &host_both, &both[1..]),
        Err(Error::Authentication)
    );
}

const CLUSTER_HEIGHT: u8 = 6;

/// A batch of 1,024 laid out by cluster. The first cluster holds the gateway,
/// another sensor and the sensor under test; the second holds another
/// gateway. Returns a fixture whose anchor is the batch's and whose
/// certificates carry whole proofs, and the second cluster's gateway.
fn clustered_fixture() -> (MerkleFixture, MlDsa65Identity, DeviceCertificate) {
    let gateway = MlDsa65Identity::generate();
    let sensor = MlDsa44Identity::generate();
    let other_gateway = MlDsa65Identity::generate();
    let commitment = KeyCommitment {
        first_generation: 1,
        height: 8,
        root: [0x3c; 32],
    };
    let mut clusters = vec![
        vec![
            unissued_certificate(GATEWAY_ID, DeviceRole::Gateway, 0, 10_000, &gateway, None),
            unissued_certificate(
                1,
                DeviceRole::Sensor,
                0,
                10_000,
                &MlDsa44Identity::generate(),
                None,
            ),
            unissued_certificate(
                SENSOR_ID,
                DeviceRole::Sensor,
                0,
                10_000,
                &sensor,
                Some(commitment),
            ),
        ],
        vec![unissued_certificate(
            101,
            DeviceRole::Gateway,
            0,
            10_000,
            &other_gateway,
            None,
        )],
    ];
    let anchor =
        issue_clustered_certificates(ANCHOR_HEIGHT, CLUSTER_HEIGHT, &mut clusters).unwrap();
    let foreign = clusters[1][0].clone();
    (
        MerkleFixture {
            anchor,
            gateway,
            gateway_certificate: clusters[0][0].clone(),
            sensor_certificate: clusters[0][2].encode().unwrap(),
            signatures: HostSignatures { identity: sensor },
            store: HostStore::default(),
        },
        other_gateway,
        foreign,
    )
}

fn with_cluster_proof(certificate: &DeviceCertificate) -> DeviceCertificate {
    let mut short = certificate.clone();
    short.pa_signature = cluster_proof(&certificate.pa_signature, CLUSTER_HEIGHT).unwrap();
    short
}

/// In a batch laid out by cluster a device derives the anchor of its
/// cluster from its own certificate, the core as the host. Under it both
/// certificates of a join carry six siblings and not ten, the two sides hash
/// one transcript, and a gateway of another cluster of the same batch, which
/// the batch's anchor accepts, is refused.
#[test]
fn a_core_sensor_joins_under_the_anchor_of_its_cluster() {
    let (mut f, other_gateway, foreign) = clustered_fixture();
    let batch = f.anchor;
    let own = DeviceCertificate::decode(&f.sensor_certificate).unwrap();
    let host_cluster = batch
        .cluster_anchor(&own.signing_bytes(), &own.pa_signature, CLUSTER_HEIGHT)
        .unwrap();
    let whole = f.sensor_certificate.clone();
    let view = CertificateView::parse(&whole).unwrap();
    let core_cluster = view
        .cluster_anchor(&core_anchor(&batch), CLUSTER_HEIGHT)
        .unwrap();
    assert_eq!(core_cluster, core_anchor(&host_cluster));
    assert_eq!(view.leaf(), certificate_leaf(&own));
    // The gateway derives the same anchor from its own certificate.
    assert_eq!(
        batch.cluster_anchor(
            &f.gateway_certificate.signing_bytes(),
            &f.gateway_certificate.pa_signature,
            CLUSTER_HEIGHT
        ),
        Some(host_cluster)
    );
    // No anchor from a proof that does not verify, or for a subtree as
    // high as the tree.
    let mut wrong = whole.clone();
    let at = wrong.len() - KEY_COMMITMENT_BYTES - 40;
    wrong[at] ^= 1;
    assert_eq!(
        CertificateView::parse(&wrong)
            .unwrap()
            .cluster_anchor(&core_anchor(&batch), CLUSTER_HEIGHT),
        Err(Error::Authentication)
    );
    for height in [0u8, ANCHOR_HEIGHT, 17] {
        assert_eq!(
            view.cluster_anchor(&core_anchor(&batch), height),
            Err(Error::InvalidConfiguration)
        );
    }

    // The join with cluster proofs, both sides judging by the cluster's
    // anchor.
    let whole_gateway = f.gateway_certificate.clone();
    f.anchor = host_cluster;
    f.gateway_certificate = with_cluster_proof(&whole_gateway);
    f.sensor_certificate = with_cluster_proof(&own).encode().unwrap();
    let (request, response, _, core_transcript, host_transcript) =
        merkle_join(&mut f, Authority::Merkle(&[core_cluster])).unwrap();
    assert_eq!(core_transcript, host_transcript);
    let saved = usize::from(ANCHOR_HEIGHT - CLUSTER_HEIGHT) * 32;
    assert_eq!((request, response), (2_525 - saved, 6_387 - saved));
    assert_eq!((request, response), (2_397, 6_259));
    // The gateway of another cluster. Under the batch's anchor the sensor
    // accepts it; under its cluster's anchor it does not.
    f.anchor = batch;
    f.gateway = other_gateway;
    f.gateway_certificate = foreign.clone();
    f.sensor_certificate = whole;
    merkle_join(&mut f, Authority::Merkle(&[core_anchor(&batch)])).unwrap();
    assert_eq!(
        merkle_join(&mut f, Authority::Merkle(&[core_cluster])).err(),
        Some(Error::Authentication)
    );
    // Its own cluster's anchor is another one.
    let foreign_cluster = batch
        .cluster_anchor(
            &foreign.signing_bytes(),
            &foreign.pa_signature,
            CLUSTER_HEIGHT,
        )
        .unwrap();
    assert_ne!(foreign_cluster, host_cluster);
    assert!(
        with_cluster_proof(&foreign)
            .verify(DeviceRole::Gateway, EPOCH, &BTreeSet::new(), &host_cluster)
            .is_err()
    );
    // A device that holds both anchors accepts both clusters: which
    // clusters a device accepts is what it holds.
    let both = MerkleAnchors(vec![host_cluster, foreign_cluster]);
    for certificate in [&foreign, &whole_gateway] {
        with_cluster_proof(certificate)
            .verify(DeviceRole::Gateway, EPOCH, &BTreeSet::new(), &both)
            .unwrap();
    }
}

/// The core computes the root of a cluster from its leaves, one at a time
/// in fixed memory, as the host computes it from all of them: for every
/// height up to six and every number of leaves, the rest void.
#[test]
fn the_core_computes_a_cluster_root_as_the_host_does() {
    let leaf = |index: u32| garudanet::merkle::leaf_digest(&[&index.to_le_bytes()]);
    for height in 1..=6u8 {
        let mut builder = garudanet_core::SubtreeRoot::new(height).unwrap();
        // No leaf at all: a tree of void leaves.
        assert_eq!(
            builder.finish(),
            MerkleTree::build(height, &[empty_leaf()]).unwrap().root()
        );
        let mut leaves = Vec::new();
        for index in 0..1u32 << height {
            leaves.push(leaf(index));
            builder.push(&leaf(index)).unwrap();
            assert_eq!(
                builder.finish(),
                subtree_root(height, &leaves).unwrap(),
                "height {height}, {} leaves",
                leaves.len()
            );
        }
        assert_eq!(builder.push(&leaf(0)), Err(Error::Capacity));
    }
    assert!(garudanet_core::SubtreeRoot::new(0).is_err());
    assert!(garudanet_core::SubtreeRoot::new(17).is_err());

    // With the certificates of a cluster: the root the core computes from
    // their leaves is the anchor the core derives from one of them.
    let (f, _, _) = clustered_fixture();
    let view = CertificateView::parse(&f.sensor_certificate).unwrap();
    let cluster = view
        .cluster_anchor(&core_anchor(&f.anchor), CLUSTER_HEIGHT)
        .unwrap();
    let gateway = certificate_leaf(&f.gateway_certificate);
    // The other sensor's leaf is the gateway's sibling, the first entry of
    // the gateway's path.
    let other: [u8; 32] = f.gateway_certificate.pa_signature[2..34]
        .try_into()
        .unwrap();
    let mut builder = garudanet_core::SubtreeRoot::new(CLUSTER_HEIGHT).unwrap();
    for leaf in [&gateway, &other, &view.leaf()] {
        builder.push(leaf).unwrap();
    }
    assert_eq!(builder.finish(), cluster.root);
    // A leaf left out gives another root.
    let mut builder = garudanet_core::SubtreeRoot::new(CLUSTER_HEIGHT).unwrap();
    builder.push(&gateway).unwrap();
    builder.push(&view.leaf()).unwrap();
    assert_ne!(builder.finish(), cluster.root);
}

/// A cluster given whole, judged by the core's parts and by the host: the
/// core pushes each certificate's leaf, or a bare leaf, into `SubtreeRoot`,
/// compares the root with its cluster anchor and applies `check_policy` to
/// every certificate; the host does the same in `verified_cluster`. Their
/// verdicts agree on a good cluster and on every way of getting it wrong.
#[test]
fn the_core_judges_a_cluster_given_whole_as_the_host_does() {
    use garudanet::mask_keys::{ClusterLeaf, PeerDirectory};
    let identities: Vec<MlDsa44Identity> = (0..5).map(|_| MlDsa44Identity::generate()).collect();
    let mut clusters = vec![
        (0..4u16)
            .map(|id| {
                unissued_certificate(
                    id + 1,
                    DeviceRole::Sensor,
                    if id == 2 { 5 } else { 0 },
                    10_000,
                    &identities[usize::from(id)],
                    None,
                )
            })
            .chain([unissued_certificate(
                GATEWAY_ID,
                DeviceRole::Gateway,
                0,
                10_000,
                &MlDsa65Identity::generate(),
                None,
            )])
            .collect::<Vec<_>>(),
        vec![unissued_certificate(
            9,
            DeviceRole::Sensor,
            0,
            10_000,
            &identities[4],
            None,
        )],
    ];
    let batch = issue_clustered_certificates(5, 3, &mut clusters).unwrap();
    let own = clusters[0][0].encode().unwrap();
    let anchor = CertificateView::parse(&own)
        .unwrap()
        .cluster_anchor(&core_anchor(&batch), 3)
        .unwrap();
    let host_anchor = MerkleAnchor::decode(&anchor.encode()).unwrap();

    let core_verdict = |leaves: &[ClusterLeaf], epoch: u32, revoked: &[u16]| -> bool {
        let Ok(mut root) = garudanet_core::SubtreeRoot::new(anchor.height) else {
            return false;
        };
        let mut members = 0;
        for leaf in leaves {
            let pushed = match leaf {
                ClusterLeaf::Certificate(certificate) => {
                    let wire = certificate.encode().unwrap();
                    let Ok(view) = CertificateView::parse(&wire) else {
                        return false;
                    };
                    if view.check_policy(ROLE_SENSOR, epoch, revoked).is_err()
                        || !(1..=64).contains(&view.device_id)
                    {
                        return false;
                    }
                    members += 1;
                    root.push(&view.leaf())
                }
                ClusterLeaf::Other(digest) => root.push(digest),
            };
            if pushed.is_err() {
                return false;
            }
        }
        root.finish() == anchor.root && members >= 2
    };
    let host_verdict = |leaves: &[ClusterLeaf], epoch: u32, revoked: &[u16]| -> bool {
        PeerDirectory::verified_cluster(
            leaves.to_vec(),
            epoch,
            &revoked.iter().copied().collect(),
            &host_anchor,
        )
        .is_ok()
    };
    let as_leaf = |certificate: &DeviceCertificate, bare: bool| {
        if bare || certificate.role != DeviceRole::Sensor {
            ClusterLeaf::Other(certificate_leaf(certificate))
        } else {
            let mut stripped = certificate.clone();
            stripped.pa_signature.clear();
            ClusterLeaf::Certificate(stripped)
        }
    };
    let good: Vec<ClusterLeaf> = clusters[0].iter().map(|c| as_leaf(c, false)).collect();
    let mut cases: Vec<(Vec<ClusterLeaf>, u32, Vec<u16>, bool)> = vec![
        (good.clone(), 5, vec![], true),
        // Sensor 3 is not valid before epoch 5: refused as a certificate,
        // accepted bare.
        (good.clone(), 4, vec![], false),
        (good.clone(), 10_001, vec![], false),
        (good.clone(), 5, vec![2], false),
    ];
    let mut third_bare = good.clone();
    third_bare[2] = as_leaf(&clusters[0][2], true);
    cases.push((third_bare, 4, vec![], true));
    let mut second_bare = good.clone();
    second_bare[1] = as_leaf(&clusters[0][1], true);
    cases.push((second_bare, 5, vec![2], true));
    let mut exchanged = good.clone();
    exchanged.swap(0, 1);
    cases.push((exchanged, 5, vec![], false));
    cases.push((good[..4].to_vec(), 5, vec![], false));
    let mut foreign = good.clone();
    foreign[3] = as_leaf(&clusters[1][0], false);
    cases.push((foreign, 5, vec![], false));
    let mut with_gateway = good.clone();
    with_gateway[4] = ClusterLeaf::Certificate(clusters[0][4].clone());
    cases.push((with_gateway, 5, vec![], false));
    let mut changed = good.clone();
    if let ClusterLeaf::Certificate(certificate) = &mut changed[0] {
        certificate.valid_until -= 1;
    }
    cases.push((changed, 5, vec![], false));
    let mut flood = good.clone();
    flood.resize(9, ClusterLeaf::Other([0; 32]));
    cases.push((flood, 5, vec![], false));
    cases.push((Vec::new(), 5, vec![], false));
    for (index, (leaves, epoch, revoked, expected)) in cases.iter().enumerate() {
        assert_eq!(
            (
                core_verdict(leaves, *epoch, revoked),
                host_verdict(leaves, *epoch, revoked)
            ),
            (*expected, *expected),
            "case {index}"
        );
    }
}
