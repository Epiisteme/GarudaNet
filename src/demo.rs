//! Executable two-sensor WSN transaction used by the repository example.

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
    protocol::{Aggregator, GatewayPolicy, AttestationSigner, AttestationVerifier},
    shamir::split,
};

const CLUSTER: u8 = 1;
const EPOCH: u32 = 1;
const GATEWAY_ID: NodeId = 100;
const UPLINK: u8 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoNodeDemoReport {
    pub node_readings: [Reading; 2],
    pub aggregate: Reading,
    pub encrypted_frame_bytes: [usize; 2],
    pub kem_ciphertext_bytes: [usize; 2],
    pub survivor_bitmap: u64,
    pub witness_count: usize,
    pub tamper_rejected: bool,
    pub replay_rejected: bool,
    pub authenticated_joins: usize,
    pub rekey_generation: u32,
}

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
    let node_ids = [1u16, 2u16];
    let node_readings = [vec![21, 55], vec![24, 60]];
    let self_seeds: [Seed; 2] = [[0x11; 32], [0x22; 32]];
    let pairwise_seed: Seed = [0x55; 32];

    let nodes = [
        MaskingNode {
            id: node_ids[0],
            self_seed: self_seeds[0],
            pairwise: BTreeMap::from([(node_ids[1], pairwise_seed)]),
        },
        MaskingNode {
            id: node_ids[1],
            self_seed: self_seeds[1],
            pairwise: BTreeMap::from([(node_ids[0], pairwise_seed)]),
        },
    ];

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
    let sensor_identities = [MlDsa44Identity::generate(), MlDsa44Identity::generate()];
    let sensor_certificates = [0usize, 1usize].map(|index| {
        issue_ml_dsa_certificate(
            node_ids[index],
            DeviceRole::Sensor,
            0,
            10_000,
            &sensor_identities[index],
            &provisioning_authority,
        )
    });
    let parameters = JoinParameters {
        cluster: Default::default(),
        suite_id: 0x01,
    };
    let joins = [0usize, 1usize].map(|index| {
        execute_authenticated_join(
            &sensor_identities[index],
            sensor_certificates[index].clone(),
            &gateway_identity,
            &gateway_certificate,
            &provisioning_verifier,
            parameters.clone(),
            [0x40 + index as u8; 32],
        )
    });
    let joins = [joins[0].clone()?, joins[1].clone()?];
    let mut node_link_states = [
        LinkKeyState::new(joins[0].0.clone()),
        LinkKeyState::new(joins[1].0.clone()),
    ];
    let mut gateway_link_states = [
        LinkKeyState::new(joins[0].1.clone()),
        LinkKeyState::new(joins[1].1.clone()),
    ];

    let local_submissions = [
        nodes[0].mask(EPOCH, &node_readings[0]),
        nodes[1].mask(EPOCH, &node_readings[1]),
    ];
    let frames = [0usize, 1usize].map(|index| {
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
    });
    let frames = [frames[0].clone()?, frames[1].clone()?];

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

    let mut replay_windows = [ReplayWindow::default(), ReplayWindow::default()];
    let mut received = Vec::with_capacity(2);
    for index in 0..2 {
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
    let mut coordinator = Aggregator::new(node_ids, 2, 2, [0; 32])?;
    coordinator.advertise(EPOCH)?;
    for submission in &received {
        coordinator.submit(submission.clone())?;
    }
    coordinator.freeze_roster(&gateway_identity)?;

    let survivor_self = node_ids
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let shares = split(&self_seeds[index], 2, 2, &[0x80 + index as u8; 32])?;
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
    let mut gateway = GatewayPolicy::new(node_ids, 2, 2, 0, [0; 32])?;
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

    Ok(TwoNodeDemoReport {
        node_readings,
        aggregate: attestation.aggregate,
        encrypted_frame_bytes: [frames[0].len(), frames[1].len()],
        kem_ciphertext_bytes: [
            joins[0].2.kem_ciphertext_bytes,
            joins[1].2.kem_ciphertext_bytes,
        ],
        survivor_bitmap: attestation.survivor_bitmap,
        witness_count: witnesses.len(),
        tamper_rejected,
        replay_rejected,
        authenticated_joins: 3,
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
}
