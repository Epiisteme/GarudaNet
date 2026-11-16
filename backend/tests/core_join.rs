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
    pqc::{
        MlDsa44Identity, MlDsa44Verifier, MlDsa65Identity, MlDsa65Verifier, MlKem512Decapsulator,
    },
    pqc_join::{GatewayPendingJoin, gateway_accept_request, issue_ml_dsa_certificate},
    protocol::{AttestationSigner, AttestationVerifier},
};
use garudanet_core::{
    Digest, Error, FRAGMENT_BYTES, FrameHeader, JOIN_ROSTER_ACK_BYTES, JoinObjectBuffer,
    JoinSignatures, JoinState, JoinTrust, KeyHandle, LinkKeyHandles, MAX_JOIN_CONFIRMATION_BYTES,
    MAX_JOIN_FRAGMENTS, MAX_JOIN_REQUEST_BYTES, MAX_JOIN_RESPONSE_BYTES,
    ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES, ML_KEM_512_CIPHERTEXT_BYTES,
    ML_KEM_512_PUBLIC_KEY_BYTES, ProtectedKemStore, ProtectedKeyStore, Result, SensorJoin,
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
    assert_eq!(len, MAX_JOIN_REQUEST_BYTES);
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
                authority_key: &f.authority_key,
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
        authority_key: &authority_key,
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
                authority_key: &authority_key,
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
                authority_key: &authority_key,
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
