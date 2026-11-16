//! Executable authenticated multi-sensor WSN transactions.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Digest, Epoch, NodeId, Reading,
    accumulator::Witness,
    aggregation::{
        OsEntropy, RosterEcho, SecAggNode, ShareDeal, ShareDelivery, Submission, SurvivorRoster,
        UnmaskRelease, collusion_bound,
    },
    error::{Error, Result},
    frame::{Header, MessageType, ReplayWindow, open_frame, seal_frame},
    join::{DeviceCertificate, DeviceRole, JoinParameters, LinkKeyState, SessionKeys},
    mask_keys::{PeerDirectory, establish_pairwise_roots},
    pqc::{MlDsa44Identity, MlDsa65Identity, MlDsa65Verifier},
    pqc_join::{JoinEvidence, SensorJoin, gateway_accept_request, issue_ml_dsa_certificate},
    protocol::{
        Aggregator, Attestation, AttestationSigner, AttestationVerifier, GatewayPolicy,
        SignedSurvivorRoster,
    },
};

const CLUSTER: u8 = 1;
const EPOCH: u32 = 1;
const MASK_KEY_GENERATION: u32 = 1;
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
    /// Pairwise mask roots established end to end between sensors.
    pub pairwise_roots: usize,
    /// Bytes the sensors transmitted to establish those roots.
    pub mask_key_uplink_bytes: usize,
    /// Bytes the gateway relayed to the sensors during establishment:
    /// every advertisement to every other sensor, deliveries, confirmations.
    pub mask_key_relay_bytes: usize,
    /// Size of one sensor's per-epoch share deal.
    pub share_deal_bytes: usize,
    /// Size of one survivor's per-epoch share release.
    pub unmask_release_bytes: usize,
    /// Colluding sensors tolerated in addition to the gateway.
    pub collusion_bound: usize,
    /// A release carrying a forged share was rejected by the aggregator.
    pub forged_share_rejected: bool,
    /// Aggregate of a second epoch in which the last sensor dropped after
    /// masking. `None` when the roster is too small to lose a sensor.
    pub dropout_epoch_aggregate: Option<Reading>,
    /// Aggregate of the third epoch, in which that sensor returned.
    pub rejoined_epoch_aggregate: Option<Reading>,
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
/// The same authenticated join, pairwise mask-key establishment, masking,
/// AEAD, replay, attestation, witness, and make-before-break rekey path is
/// exercised for every invocation.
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

struct EpochOutcome {
    attestation: Attestation,
    witnesses: usize,
    frame_bytes: Vec<usize>,
    forged_share_rejected: bool,
    share_deal_bytes: usize,
    unmask_release_bytes: usize,
}

struct Cluster<'a> {
    node_ids: &'a [NodeId],
    nodes: &'a mut [SecAggNode],
    node_links: &'a [LinkKeyState],
    gateway_links: &'a [LinkKeyState],
    replay_windows: &'a mut [ReplayWindow],
    coordinator: &'a mut Aggregator,
    gateway: &'a mut GatewayPolicy,
    gateway_identity: &'a MlDsa65Identity,
}

/// Runs one aggregation epoch end to end. Every protocol object crosses its
/// wire encoding, masked inputs travel in Ascon frames, and `lost` names the
/// sensors whose masked input never reaches the gateway.
fn run_epoch(
    cluster: &mut Cluster<'_>,
    epoch: Epoch,
    readings: &[Reading],
    lost: &BTreeSet<NodeId>,
) -> Result<EpochOutcome> {
    let gateway_verifier = cluster.gateway_identity.verifier();
    let mut rng = OsEntropy;

    // Rounds 0 and 1: advertise, then collect one share deal per sensor and
    // route each sealed share pair to its holder.
    cluster.coordinator.advertise(epoch)?;
    let mut share_deal_bytes = 0;
    for node in cluster.nodes.iter_mut() {
        let wire = node.deal(epoch, &mut rng)?.encode()?;
        share_deal_bytes = wire.len();
        cluster.coordinator.accept_deal(ShareDeal::decode(&wire)?)?;
    }
    let participants = cluster.coordinator.close_dealing()?;
    for node in cluster.nodes.iter_mut() {
        for delivery in cluster.coordinator.deliveries_for(node.id())? {
            node.receive_share(&ShareDelivery::decode(&delivery.encode()?)?)?;
        }
    }

    // Round 2: masked inputs in authenticated, replay-protected frames.
    let mut frames = Vec::with_capacity(cluster.nodes.len());
    for (index, node) in cluster.nodes.iter_mut().enumerate() {
        let submission = node.mask(&participants, &readings[index])?;
        frames.push(seal_frame(
            Header {
                message_type: MessageType::R2,
                cluster: CLUSTER,
                source: cluster.node_ids[index],
                epoch,
                sequence: 1,
            },
            UPLINK,
            &cluster.node_links[index].active().uplink,
            &encode_submission(&submission),
        )?);
    }

    let mut tampered = frames[0].clone();
    let last = tampered.last_mut().ok_or(Error::InvalidFrame)?;
    *last ^= 1;
    if !matches!(
        open_frame(&tampered, UPLINK, &cluster.gateway_links[0].active().uplink),
        Err(Error::Authentication)
    ) {
        return Err(Error::Integrity);
    }

    let mut received = Vec::with_capacity(frames.len());
    for (index, frame) in frames.iter().enumerate() {
        if lost.contains(&cluster.node_ids[index]) {
            continue;
        }
        let header = Header::decode(frame)?;
        cluster.replay_windows[index].precheck(epoch, header.epoch, header.sequence)?;
        let (opened_header, plaintext) =
            open_frame(frame, UPLINK, &cluster.gateway_links[index].active().uplink)?;
        cluster.replay_windows[index].commit(epoch, header.epoch, header.sequence)?;
        if opened_header.message_type != MessageType::R2
            || opened_header.source != cluster.node_ids[index]
            || opened_header.cluster != CLUSTER
        {
            return Err(Error::InvalidFrame);
        }
        let submission = decode_submission(opened_header.source, &plaintext)?;
        cluster.coordinator.submit(submission.clone())?;
        received.push(submission);
    }
    if !matches!(
        cluster.replay_windows[0].precheck(epoch, epoch, 1),
        Err(Error::Replay)
    ) {
        return Err(Error::Replay);
    }

    // Round 3: the gateway signs the roster. Each survivor checks that
    // signature, then echoes the roster to every other survivor under a
    // pairwise key the gateway does not hold.
    let signed: SignedSurvivorRoster = cluster
        .coordinator
        .freeze_roster(cluster.gateway_identity)?
        .clone();
    let roster = SurvivorRoster::decode(&signed.roster.encode()?)?;
    signed.verify(&gateway_verifier)?;
    for node in cluster.nodes.iter_mut() {
        if roster.survivors.contains(&node.id()) {
            let echoes = node.echo(&roster)?;
            cluster.coordinator.relay_echoes(node.id(), &echoes)?;
        }
    }

    // Round 4: a survivor that holds a quorum of echoes releases one share
    // per participant. The aggregator verifies every share against the
    // dealer's commitments.
    let mut forged_share_rejected = false;
    let mut unmask_release_bytes = 0;
    for node in cluster.nodes.iter_mut() {
        if !roster.survivors.contains(&node.id()) {
            continue;
        }
        let mut echoes = Vec::new();
        for echo in cluster.coordinator.echoes_for(node.id()) {
            echoes.push(RosterEcho::decode(&echo.encode())?);
        }
        let wire = node.release(&roster, &echoes)?.encode()?;
        unmask_release_bytes = wire.len();
        let release = UnmaskRelease::decode(&wire)?;
        if !forged_share_rejected {
            // Demonstrate the check once: a single flipped bit in one share
            // makes the whole release unacceptable.
            let mut forged = release.clone();
            if let Some(share) = forged.self_mask_shares.values_mut().next() {
                share.value[0] ^= 1;
            }
            forged_share_rejected =
                cluster.coordinator.accept_release(forged) == Err(Error::InvalidShare);
            if !forged_share_rejected {
                return Err(Error::Integrity);
            }
        }
        cluster.coordinator.accept_release(release)?;
    }
    let (attestation, accumulator) = cluster.coordinator.finalize(cluster.gateway_identity)?;

    let witnesses: Vec<Witness> = received
        .iter()
        .map(|submission| accumulator.witness(submission.node, submission.commitment))
        .collect::<Result<_>>()?;
    cluster.gateway.verify_with_witnesses_and_advance(
        &attestation,
        &witnesses,
        &gateway_verifier,
    )?;
    Ok(EpochOutcome {
        attestation,
        witnesses: witnesses.len(),
        frame_bytes: frames.iter().map(Vec::len).collect(),
        forged_share_rejected,
        share_deal_bytes,
        unmask_release_bytes,
    })
}

/// Executes the authenticated joins, the sensor-to-sensor mask-key
/// establishment, up to three aggregation epochs (all present, one dropout,
/// dropout returned), witness verification, and a make-before-break rekey.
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
    let mut join_nonces = vec![[0u8; 32]; participant_count + 1];
    for nonce in join_nonces.iter_mut() {
        crate::crypto::os_random(nonce)?;
    }
    let joins: Vec<_> = (0..participant_count)
        .map(|index| {
            execute_authenticated_join(
                &sensor_identities[index],
                sensor_certificates[index].clone(),
                &gateway_identity,
                &gateway_certificate,
                &provisioning_verifier,
                parameters.clone(),
                join_nonces[index],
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

    // Sensors establish pairwise mask roots with each other. The gateway
    // relays the signed ML-KEM objects and learns none of the roots.
    let directory = PeerDirectory::verified(
        sensor_certificates.iter().cloned(),
        EPOCH,
        &BTreeSet::new(),
        &provisioning_verifier,
    )?;
    let identities: BTreeMap<NodeId, &MlDsa44Identity> =
        node_ids.iter().copied().zip(&sensor_identities).collect();
    let (roots, mask_key_bytes) =
        establish_pairwise_roots(CLUSTER, MASK_KEY_GENERATION, &directory, &identities)?;
    let pairwise_roots = roots.values().map(|own| own.peers().len()).sum::<usize>() / 2;
    let mut nodes: Vec<SecAggNode> = roots
        .into_values()
        .map(|roots| SecAggNode::new(roots, threshold))
        .collect::<Result<_>>()?;

    let mut replay_windows: Vec<_> = (0..participant_count)
        .map(|_| ReplayWindow::default())
        .collect();
    let mut coordinator = Aggregator::new(
        CLUSTER,
        MASK_KEY_GENERATION,
        node_ids.clone(),
        threshold,
        2,
        [0; 32],
    )?;
    let mut gateway = GatewayPolicy::new(node_ids.clone(), threshold, 2, 0, [0; 32])?;
    let mut cluster = Cluster {
        node_ids: &node_ids,
        nodes: &mut nodes,
        node_links: &node_link_states,
        gateway_links: &gateway_link_states,
        replay_windows: &mut replay_windows,
        coordinator: &mut coordinator,
        gateway: &mut gateway,
        gateway_identity: &gateway_identity,
    };

    // Epoch 1: every sensor contributes.
    let first = run_epoch(&mut cluster, EPOCH, &node_readings, &BTreeSet::new())?;

    // Epoch 2: the last sensor deals and masks, then its input is lost. The
    // survivors' releases recover only that sensor's epoch-2 pairwise seeds.
    // Epoch 3: the sensor returns and is masked by seeds never revealed.
    let (dropout_epoch_aggregate, rejoined_epoch_aggregate) = if participant_count > threshold {
        let dropped = BTreeSet::from([node_ids[participant_count - 1]]);
        let second = run_epoch(&mut cluster, EPOCH + 1, &node_readings, &dropped)?;
        let third = run_epoch(&mut cluster, EPOCH + 2, &node_readings, &BTreeSet::new())?;
        (
            Some(second.attestation.aggregate),
            Some(third.attestation.aggregate),
        )
    } else {
        (None, None)
    };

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
        join_nonces[participant_count],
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
        aggregate: first.attestation.aggregate,
        encrypted_frame_bytes: first.frame_bytes,
        kem_ciphertext_bytes: joins
            .iter()
            .map(|join| join.2.kem_ciphertext_bytes)
            .collect(),
        survivor_bitmap: first.attestation.survivor_bitmap,
        witness_count: first.witnesses,
        // `run_epoch` returns an error unless both rejections occurred.
        tamper_rejected: true,
        replay_rejected: true,
        authenticated_joins: participant_count + 1,
        rekey_generation: node_link_states[0].generation(),
        pairwise_roots,
        mask_key_uplink_bytes: mask_key_bytes.uplink(),
        mask_key_relay_bytes: mask_key_bytes.downlink(participant_count),
        share_deal_bytes: first.share_deal_bytes,
        unmask_release_bytes: first.unmask_release_bytes,
        collusion_bound: collusion_bound(participant_count, threshold),
        forged_share_rejected: first.forged_share_rejected,
        dropout_epoch_aggregate,
        rejoined_epoch_aggregate,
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
        assert_eq!(report.pairwise_roots, 1);
        assert!(report.forged_share_rejected);
        // Two of two cannot lose a sensor.
        assert_eq!(report.dropout_epoch_aggregate, None);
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

    #[test]
    fn pairwise_roots_are_established_and_dropout_recovery_is_exact() {
        let report = run_five_node_gateway_demo().unwrap();
        assert_eq!(report.pairwise_roots, 10);
        assert_eq!(report.collusion_bound, 0);
        assert!(report.forged_share_rejected);
        assert_eq!(report.share_deal_bytes, ShareDeal::encoded_len(5));
        assert_eq!(report.unmask_release_bytes, UnmaskRelease::encoded_len(5));
        assert!(report.mask_key_uplink_bytes > 5 * 3_229);
        assert!(report.mask_key_relay_bytes > 5 * 4 * 3_229 + 10 * 768);
        // Sensor 5 ([23, 57]) drops in the second epoch and returns in the third.
        assert_eq!(report.dropout_epoch_aggregate, Some(vec![91, 215]));
        assert_eq!(report.rejoined_epoch_aggregate, Some(vec![114, 272]));
    }
}
