//! Executable authenticated multi-sensor WSN transactions.

use std::collections::BTreeMap;

use crate::{
    Digest, NodeId, Reading, Seed,
    accumulator::Witness,
    aggregation::{MaskingNode, RecoveryShares, Submission},
    error::{Error, Result},
    frame::{Header, MessageType, ReplayWindow, open_frame, seal_frame},
    join::{DeviceCertificate, DeviceRole, JoinParameters, LinkKeyState, SessionKeys},
    pqc::{MlDsa44Identity, MlDsa65Identity, MlDsa65Verifier},
    pqc_join::{JoinEvidence, SensorJoin, gateway_accept_request, issue_ml_dsa_certificate},
    protocol::{Aggregator, AttestationSigner, AttestationVerifier, GatewayPolicy},
    shamir::split,
};

const CLUSTER: u8 = 1;
const EPOCH: u32 = 1;
const GATEWAY_ID: NodeId = 100;
const UPLINK: u8 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorDemoReport {
    pub node_readings: Vec<Reading>,
    pub aggregate: Reading,
    pub encrypted_frame_bytes: Vec<usize>,
    pub kem_ciphertext_bytes: Vec<usize>,
    pub survivor_bitmap: u64,
    pub witness_count: usize,
    pub tamper_rejected: bool,
    pub replay_rejected: bool,
    pub authenticated_joins: usize,
    pub rekey_generation: u32,
}

/// Compatibility alias for callers of the original two-node demonstration.
pub type TwoNodeDemoReport = SensorDemoReport;

fn execute_authenticated_join(
    sensor_identity: &impl AttestationSigner,
    sensor_certificate: DeviceCertificate,
    gateway_identity: &impl AttestationSigner,
    gateway_certificate: &DeviceCertificate,
    provisioning_authority: &impl AttestationVerifier,
    parameters: JoinParameters,
    nonce_value: [u8; 32],
) -> Result<(SessionKeys, SessionKeys, JoinEvidence)> {
    let revoked = std::collections::BTreeSet::new();
    let (sensor_join, request_wire) =
        SensorJoin::begin(sensor_certificate, parameters.suite_id, nonce_value)?;
    let (gateway_pending, response_wire) = gateway_accept_request(
        &request_wire,
        EPOCH,
        &revoked,
        provisioning_authority,
        gateway_certificate,
        gateway_identity,
        parameters,
    )?;
    let (sensor_pending, confirmation_wire) = sensor_join.handle_response(
        &response_wire,
        EPOCH,
        &revoked,
        provisioning_authority,
        sensor_identity,
    )?;
    let (gateway_established, roster_ack) =
        gateway_pending.handle_confirmation(&confirmation_wire)?;
    let sensor_keys = sensor_pending.handle_roster_ack(&roster_ack)?;
    if sensor_keys != gateway_established.keys {
        return Err(Error::Integrity);
    }
    Ok((
        sensor_keys,
        gateway_established.keys,
        gateway_established.evidence,
    ))
}

fn encode_submission(submission: &Submission) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + submission.masked.len() * 4 + 32);
    payload.push(submission.masked.len() as u8);
    for value in &submission.masked {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    payload.extend_from_slice(&submission.commitment);
    payload
}

fn decode_submission(node: NodeId, payload: &[u8]) -> Result<Submission> {
    let Some((&dimensions, rest)) = payload.split_first() else {
        return Err(Error::InvalidFrame);
    };
    let vector_bytes = usize::from(dimensions) * 4;
    if dimensions == 0 || rest.len() != vector_bytes + 32 {
        return Err(Error::InvalidFrame);
    }
    let masked = rest[..vector_bytes]
        .chunks_exact(4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("four-byte chunk")))
        .collect();
    let commitment: Digest = rest[vector_bytes..]
        .try_into()
        .map_err(|_| Error::InvalidFrame)?;
    Ok(Submission {
        node,
        masked,
        commitment,
    })
}

/// Runs a complete transaction with two sensor nodes and one gateway. The
/// gateway co-locates the design's AGN/ACC roles for this small demonstration.
pub fn run_two_node_gateway_demo() -> Result<TwoNodeDemoReport> {
    run_two_node_gateway_demo_with_readings([vec![21, 55], vec![24, 60]])
}

/// Runs the secure transaction with caller-provided two-dimensional readings.
/// The same authenticated join, masking, AEAD, replay, attestation, witness,
/// and make-before-break rekey path is exercised for every invocation.
pub fn run_two_node_gateway_demo_with_readings(
    node_readings: [Reading; 2],
) -> Result<TwoNodeDemoReport> {
    run_gateway_demo_with_readings(node_readings.into())
}

/// Runs the default five-witness secure transaction.
pub fn run_five_node_gateway_demo() -> Result<SensorDemoReport> {
    run_five_node_gateway_demo_with_readings([
        vec![21, 55],
        vec![24, 60],
        vec![19, 48],
        vec![27, 52],
        vec![23, 57],
    ])
}

pub fn run_five_node_gateway_demo_with_readings(
    node_readings: [Reading; 5],
) -> Result<SensorDemoReport> {
    run_gateway_demo_with_readings(node_readings.into())
}

/// Executes the authenticated join, protected R1 upload, threshold unmasking,
/// witness verification, replay/tamper checks, and rekey for every participant.
pub fn run_gateway_demo_with_readings(node_readings: Vec<Reading>) -> Result<SensorDemoReport> {
    let participant_count = node_readings.len();
    if !(2..=64).contains(&participant_count) {
        return Err(Error::InvalidConfig(
            "secure demo requires 2..=64 participating sensors",
        ));
    }
    if node_readings.iter().any(|reading| reading.len() != 2) {
        return Err(Error::InvalidConfig(
            "secure demo requires exactly two dimensions per sensor",
        ));
    }
    let threshold = participant_count / 2 + 1;
    let node_ids: Vec<NodeId> = (1..=participant_count as NodeId).collect();
    let self_seeds: Vec<Seed> = node_ids
        .iter()
        .map(|id| [0x10u8.wrapping_add(*id as u8); 32])
        .collect();
    let mut nodes: Vec<MaskingNode> = node_ids
        .iter()
        .enumerate()
        .map(|(index, id)| MaskingNode {
            id: *id,
            self_seed: self_seeds[index],
            pairwise: BTreeMap::new(),
        })
        .collect();
    for left in 0..participant_count {
        for right in (left + 1)..participant_count {
            let seed = [0x55u8
                .wrapping_add((left as u8).wrapping_mul(17))
                .wrapping_add((right as u8).wrapping_mul(31)); 32];
            nodes[left].pairwise.insert(node_ids[right], seed);
            nodes[right].pairwise.insert(node_ids[left], seed);
        }
    }

    let provisioning_authority = MlDsa65Identity::generate();
    let provisioning_verifier = MlDsa65Verifier::from_signing_key(&provisioning_authority);
    let gateway_identity = MlDsa65Identity::generate();
    let gateway_certificate = issue_ml_dsa_certificate(
        GATEWAY_ID,
        DeviceRole::Gateway,
        0,
        10_000,
        &gateway_identity,
        &provisioning_authority,
    );
    let sensor_identities: Vec<_> = (0..participant_count)
        .map(|_| MlDsa44Identity::generate())
        .collect();
    let sensor_certificates: Vec<_> = (0..participant_count)
        .map(|index| {
            issue_ml_dsa_certificate(
                node_ids[index],
                DeviceRole::Sensor,
                0,
                10_000,
                &sensor_identities[index],
                &provisioning_authority,
            )
        })
        .collect();
    let parameters = JoinParameters {
        cluster: Default::default(),
        suite_id: 0x01,
    };
    let joins: Vec<_> = (0..participant_count)
        .map(|index| {
            execute_authenticated_join(
                &sensor_identities[index],
                sensor_certificates[index].clone(),
                &gateway_identity,
                &gateway_certificate,
                &provisioning_verifier,
                parameters.clone(),
                [0x40u8.wrapping_add(index as u8); 32],
            )
        })
        .collect::<Result<_>>()?;
    let mut node_link_states: Vec<_> = joins
        .iter()
        .map(|join| LinkKeyState::new(join.0.clone()))
        .collect();
    let mut gateway_link_states: Vec<_> = joins
        .iter()
        .map(|join| LinkKeyState::new(join.1.clone()))
        .collect();

    let local_submissions: Vec<_> = nodes
        .iter()
        .zip(&node_readings)
        .map(|(node, reading)| node.mask(EPOCH, reading))
        .collect();
    let frames: Vec<_> = (0..participant_count)
        .map(|index| {
            seal_frame(
                Header {
                    message_type: MessageType::R1,
                    cluster: CLUSTER,
                    source: node_ids[index],
                    epoch: EPOCH,
                    sequence: 1,
                },
                UPLINK,
                &node_link_states[index].active().uplink,
                &encode_submission(&local_submissions[index]),
            )
        })
        .collect::<Result<_>>()?;

    let mut tampered = frames[0].clone();
    let last = tampered.last_mut().ok_or(Error::InvalidFrame)?;
    *last ^= 1;
    let tamper_rejected = matches!(
        open_frame(&tampered, UPLINK, &gateway_link_states[0].active().uplink,),
        Err(Error::Authentication)
    );
    if !tamper_rejected {
        return Err(Error::Integrity);
    }

    let mut replay_windows: Vec<_> = (0..participant_count)
        .map(|_| ReplayWindow::default())
        .collect();
    let mut received = Vec::with_capacity(participant_count);
    for index in 0..participant_count {
        let header = Header::decode(&frames[index])?;
        replay_windows[index].precheck(EPOCH, header.epoch, header.sequence)?;
        let (opened_header, plaintext) = open_frame(
            &frames[index],
            UPLINK,
            &gateway_link_states[index].active().uplink,
        )?;
        replay_windows[index].commit(EPOCH, header.epoch, header.sequence)?;
        if opened_header.message_type != MessageType::R1
            || opened_header.source != node_ids[index]
            || opened_header.cluster != CLUSTER
        {
            return Err(Error::InvalidFrame);
        }
        received.push(decode_submission(opened_header.source, &plaintext)?);
    }
    let replay_rejected = matches!(
        replay_windows[0].precheck(EPOCH, EPOCH, 1),
        Err(Error::Replay)
    );
    if !replay_rejected {
        return Err(Error::Replay);
    }

    let gateway_verifier = gateway_identity.verifier();
    let mut coordinator = Aggregator::new(node_ids.clone(), threshold, 2, [0; 32])?;
    coordinator.advertise(EPOCH)?;
    for submission in &received {
        coordinator.submit(submission.clone())?;
    }
    coordinator.freeze_roster(&gateway_identity)?;

    let survivor_self = node_ids
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let random = vec![0x80u8.wrapping_add(index as u8); (threshold - 1) * 32];
            let shares = split(
                &self_seeds[index],
                threshold as u8,
                participant_count as u8,
                &random,
            )?;
            Ok((*node, shares))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let (attestation, accumulator) = coordinator.finalize_from_shares(
        RecoveryShares {
            survivor_self,
            dropout_pairwise: BTreeMap::new(),
        },
        &gateway_identity,
    )?;

    let witnesses: Vec<Witness> = received
        .iter()
        .map(|submission| accumulator.witness(submission.node, submission.commitment))
        .collect::<Result<_>>()?;
    let mut gateway = GatewayPolicy::new(node_ids, threshold, 2, 0, [0; 32])?;
    gateway.verify_with_witnesses_and_advance(&attestation, &witnesses, &gateway_verifier)?;

    // Make-before-break rekey: the old active keys remain usable while a
    // complete fresh authenticated join establishes the pending generation.
    let old_uplink = node_link_states[0].active().uplink;
    let (new_sensor_keys, new_gateway_keys, _rekey_evidence) = execute_authenticated_join(
        &sensor_identities[0],
        sensor_certificates[0].clone(),
        &gateway_identity,
        &gateway_certificate,
        &provisioning_verifier,
        parameters,
        [0x90; 32],
    )?;
    node_link_states[0].begin_rekey(new_sensor_keys)?;
    gateway_link_states[0].begin_rekey(new_gateway_keys)?;
    if node_link_states[0].active().uplink != old_uplink {
        return Err(Error::InvalidState);
    }
    node_link_states[0].commit_rekey()?;
    gateway_link_states[0].commit_rekey()?;
    if node_link_states[0].active().uplink == old_uplink
        || node_link_states[0].active() != gateway_link_states[0].active()
    {
        return Err(Error::Integrity);
    }

    Ok(SensorDemoReport {
        node_readings,
        aggregate: attestation.aggregate,
        encrypted_frame_bytes: frames.iter().map(Vec::len).collect(),
        kem_ciphertext_bytes: joins
            .iter()
            .map(|join| join.2.kem_ciphertext_bytes)
            .collect(),
        survivor_bitmap: attestation.survivor_bitmap,
        witness_count: witnesses.len(),
        tamper_rejected,
        replay_rejected,
        authenticated_joins: participant_count + 1,
        rekey_generation: node_link_states[0].generation(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_node_transaction_is_secure_and_releases_only_the_sum() {
        let report = run_two_node_gateway_demo().unwrap();
        assert_eq!(report.aggregate, vec![45, 115]);
        assert_eq!(report.survivor_bitmap, 0b11);
        assert_eq!(report.witness_count, 2);
        assert_eq!(report.kem_ciphertext_bytes, [768, 768]);
        assert!(report.tamper_rejected);
        assert!(report.replay_rejected);
        assert_eq!(report.authenticated_joins, 3);
        assert_eq!(report.rekey_generation, 1);
    }

    #[test]
    fn five_witness_transaction_authenticates_every_sensor_and_releases_sum() {
        let report = run_five_node_gateway_demo().unwrap();
        assert_eq!(report.aggregate, vec![114, 272]);
        assert_eq!(report.survivor_bitmap, 0b1_1111);
        assert_eq!(report.witness_count, 5);
        assert_eq!(report.encrypted_frame_bytes.len(), 5);
        assert_eq!(report.kem_ciphertext_bytes, vec![768; 5]);
        assert!(report.tamper_rejected);
        assert!(report.replay_rejected);
        assert_eq!(report.authenticated_joins, 6);
        assert_eq!(report.rekey_generation, 1);
    }
}
