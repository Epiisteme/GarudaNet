//! Measures GarudaNet and its classical baseline side by side.
//!
//! One process, one host, one build profile. Every comparison alternates the
//! two sides repetition by repetition, so that neither is measured on a
//! warmer or a quieter machine than the other. The program writes raw timing
//! samples in nanoseconds and exact wire sizes as JSON on standard output and
//! computes no statistic: medians and ratios are computed afterwards by the
//! article's evidence generator.
//!
//! Run with `cargo run --release --bin garudanet-baseline > run.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use garudanet::{
    Epoch, NodeId, Reading, Seed,
    aggregation::{
        OsEntropy, PairwiseRoots, RosterEcho, SecAggNode, ShareDeal, Submission, SurvivorRoster,
        UnmaskRelease, collusion_bound,
    },
    config::ClusterConfig,
    crypto::os_random,
    error::Result,
    join::{DeviceRole, JoinParameters},
    mask_keys::{
        ClusterLeaf, CommittedMaskKeys, PeerDirectory, establish_pairwise_roots,
        establish_pairwise_roots_committed,
    },
    merkle::{
        KeyCommitment, certificate_leaf, cluster_proof, issue_clustered_certificates,
        issue_merkle_certificates, path_from_leaves,
    },
    pqc::{
        MlDsa44Identity, MlDsa65Identity, MlDsa65Verifier, MlKem512Decapsulator,
        ml_kem_512_encapsulate,
    },
    pqc_join::{
        SensorJoin, gateway_accept_request, issue_ml_dsa_certificate, unissued_certificate,
    },
    protocol::{Aggregator, AttestationSigner, AttestationVerifier, SignedSurvivorRoster},
    rounds::{
        decode_echoes, decode_share_deliveries, encode_echoes, encode_share_deliveries,
        share_deliveries_len,
    },
    transport::{
        DOWNLINK, FRAME_OVERHEAD_BYTES, ObjectKind, ObjectReceiver, ObjectSender, UPLINK,
        fragment_count, framed_len,
    },
};
use garudanet_baseline::{
    join as classical_join,
    roots::{ClassicalDirectory, establish_classical_roots},
    secagg::{Server, User, run_epoch},
    suite::{DhKey, Ed25519Identity, verify_batch},
};
use serde_json::{Value, json};

const DIMENSIONS: usize = 4;
const EPOCHS_PER_CASE: usize = 30;
/// Height of the tree of a batch of certificates: 1,024 devices.
const ANCHOR_HEIGHT: u8 = 10;
/// Height of a sensor's tree of generation keys: 256 generations.
const KEY_TREE_HEIGHT: u8 = 8;

/// Certifies `certificates` in a batch of 1,024: the remaining leaves are
/// certificates of other devices, so that the tree is as full, and a proof
/// as long, as in a deployment of that size.
fn certify_in_batch(
    certificates: &mut Vec<garudanet::join::DeviceCertificate>,
) -> garudanet::merkle::MerkleAnchor {
    let wanted = certificates.len();
    let filler = MlDsa44Identity::generate();
    for id in 0..(1usize << ANCHOR_HEIGHT) - wanted {
        certificates.push(unissued_certificate(
            1_000 + id as NodeId,
            DeviceRole::Sensor,
            0,
            10_000,
            &filler,
            None,
        ));
    }
    let anchor = issue_merkle_certificates(ANCHOR_HEIGHT, certificates).unwrap();
    certificates.truncate(wanted);
    anchor
}

fn time<T>(reps: usize, mut f: impl FnMut() -> T) -> Vec<u64> {
    let mut out = Vec::with_capacity(reps);
    for _ in 0..reps {
        let start = Instant::now();
        let value = f();
        out.push(start.elapsed().as_nanos() as u64);
        std::hint::black_box(value);
    }
    out
}

fn timed<T>(f: impl FnOnce() -> Result<T>) -> Result<(T, u64)> {
    let start = Instant::now();
    let value = f()?;
    Ok((value, start.elapsed().as_nanos() as u64))
}

fn random_seed() -> Seed {
    let mut seed = [0u8; 32];
    os_random(&mut seed).unwrap();
    seed
}

/// The benchmark's threshold rule: the smallest `t` above two thirds.
fn threshold_for(members: usize) -> usize {
    members * 2 / 3 + 1
}

fn readings(members: usize) -> Vec<Reading> {
    (0..members).map(|i| vec![i as u32 + 1, 2, 3, 4]).collect()
}

fn expected_sum(readings: &[Reading], lost: &BTreeSet<NodeId>) -> Reading {
    let mut total = vec![0u32; DIMENSIONS];
    for (index, reading) in readings.iter().enumerate() {
        if !lost.contains(&(index as NodeId + 1)) {
            for (t, v) in total.iter_mut().zip(reading) {
                *t = t.wrapping_add(*v);
            }
        }
    }
    total
}

fn framing(objects: &[usize]) -> Value {
    json!({
        "objects": objects,
        "object_bytes": objects.iter().sum::<usize>(),
        "frames": objects.iter().copied().map(fragment_count).sum::<usize>(),
        "air_bytes": objects.iter().copied().map(framed_len).sum::<usize>(),
    })
}

/// Per-step and per-sensor times of one side of the comparison.
#[derive(Default)]
struct Times {
    steps: BTreeMap<&'static str, Vec<u64>>,
    /// One total per surviving sensor per epoch: every step it ran.
    survivor_totals: Vec<u64>,
    /// One total per epoch: everything the gateway ran.
    server: Vec<u64>,
    current: BTreeMap<NodeId, u64>,
}

impl Times {
    fn step(&mut self, id: NodeId, step: &'static str, ns: u64) {
        self.steps.entry(step).or_default().push(ns);
        *self.current.entry(id).or_default() += ns;
    }

    fn end_epoch(&mut self, lost: &BTreeSet<NodeId>, server_ns: u64) {
        for (id, total) in std::mem::take(&mut self.current) {
            if !lost.contains(&id) {
                self.survivor_totals.push(total);
            }
        }
        self.server.push(server_ns);
    }

    fn json(&self) -> Value {
        json!({
            "step_ns": self.steps,
            "survivor_total_ns": self.survivor_totals,
            "server_total_ns": self.server,
        })
    }
}

/// GarudaNet sensors with fresh random pairwise roots. How the roots were
/// agreed does not affect an epoch; their establishment is measured apart.
fn garudanet_cluster(members: usize, threshold: usize) -> Vec<SecAggNode> {
    let mut edge: BTreeMap<(NodeId, NodeId), Seed> = BTreeMap::new();
    for low in 1..=members as NodeId {
        for high in (low + 1)..=members as NodeId {
            edge.insert((low, high), random_seed());
        }
    }
    (1..=members as NodeId)
        .map(|id| {
            let roots = (1..=members as NodeId)
                .filter(|peer| *peer != id)
                .map(|peer| (peer, edge[&(id.min(peer), id.max(peer))]))
                .collect();
            SecAggNode::new(PairwiseRoots::new(1, 1, id, roots).unwrap(), threshold).unwrap()
        })
        .collect()
}

/// One GarudaNet epoch at the level of protocol objects, each passing
/// through its wire encoding. The gateway signs the survivor roster and the
/// released aggregate with ML-DSA-65 and every survivor verifies the roster
/// signature, as on the link. The sensors in `lost` deal and mask, and their
/// masked input never arrives. Returns whether the aggregate is exact and
/// the objects of the lowest-numbered survivor.
#[allow(clippy::too_many_arguments)]
fn garudanet_epoch(
    nodes: &mut [SecAggNode],
    aggregator: &mut Aggregator,
    gateway: &MlDsa65Identity,
    gateway_verifier: &MlDsa65Verifier,
    epoch: Epoch,
    readings: &[Reading],
    lost: &BTreeSet<NodeId>,
    times: &mut Times,
) -> Result<(bool, Vec<usize>, Vec<usize>)> {
    let mut rng = OsEntropy;
    let reporter = nodes
        .iter()
        .map(SecAggNode::id)
        .find(|id| !lost.contains(id))
        .unwrap();
    let (mut uplink, mut downlink) = (Vec::new(), Vec::new());
    let mut server_ns = 0u64;

    // Round 1: advertisement down, share deal up.
    let (context, ns) = timed(|| aggregator.advertise(epoch))?;
    server_ns += ns;
    downlink.push(context.encode().len());
    for node in nodes.iter_mut() {
        let id = node.id();
        let (wire, ns) = timed(|| node.deal(epoch, &mut rng)?.encode())?;
        times.step(id, "deal", ns);
        if id == reporter {
            uplink.push(wire.len());
        }
        let (_, ns) = timed(|| aggregator.accept_deal(ShareDeal::decode(&wire)?))?;
        server_ns += ns;
    }
    let (participants, ns) = timed(|| aggregator.close_dealing())?;
    server_ns += ns;

    // Round 2: participants and share deliveries down, masked input up.
    for (node, reading) in nodes.iter_mut().zip(readings) {
        let id = node.id();
        let (wire, ns) =
            timed(|| encode_share_deliveries(&participants, &aggregator.deliveries_for(id)?))?;
        server_ns += ns;
        if id == reporter {
            downlink.push(wire.len());
        }
        let (wire, ns) = timed(|| {
            let (participants, deliveries) = decode_share_deliveries(&wire)?;
            for delivery in &deliveries {
                node.receive_share(delivery)?;
            }
            node.mask(&participants, reading)?.encode()
        })?;
        times.step(id, "receive_and_mask", ns);
        if id == reporter {
            uplink.push(wire.len());
        }
        if !lost.contains(&id) {
            let (_, ns) = timed(|| aggregator.submit(Submission::decode(id, &wire)?))?;
            server_ns += ns;
        }
    }

    // Round 3: signed survivor roster down, roster echoes up.
    let (roster_wire, ns) = timed(|| aggregator.freeze_roster(gateway)?.encode())?;
    server_ns += ns;
    downlink.push(roster_wire.len());
    let mut rosters: BTreeMap<NodeId, SurvivorRoster> = BTreeMap::new();
    for node in nodes.iter_mut().filter(|node| !lost.contains(&node.id())) {
        let id = node.id();
        let (wire, ns) = timed(|| {
            let signed = SignedSurvivorRoster::decode(&roster_wire)?;
            signed.verify(gateway_verifier)?;
            let echoes = node.echo(&signed.roster)?;
            rosters.insert(id, signed.roster);
            Ok(encode_echoes(&echoes))
        })?;
        times.step(id, "verify_roster_and_echo", ns);
        if id == reporter {
            uplink.push(wire.len());
        }
        let (_, ns) = timed(|| aggregator.relay_echoes(id, &decode_echoes(&wire)?))?;
        server_ns += ns;
    }

    // Round 4: relayed echoes down, share release up.
    for node in nodes.iter_mut().filter(|node| !lost.contains(&node.id())) {
        let id = node.id();
        let (wire, ns) = timed(|| Ok(encode_echoes(&aggregator.echoes_for(id))))?;
        server_ns += ns;
        if id == reporter {
            downlink.push(wire.len());
        }
        let (wire, ns) = timed(|| {
            node.release(&rosters[&id], &decode_echoes(&wire)?)?
                .encode()
        })?;
        times.step(id, "release", ns);
        if id == reporter {
            uplink.push(wire.len());
        }
        let (_, ns) = timed(|| aggregator.accept_release(UnmaskRelease::decode(&wire)?))?;
        server_ns += ns;
    }
    let ((attestation, _), ns) = timed(|| aggregator.finalize(gateway))?;
    server_ns += ns;
    times.end_epoch(lost, server_ns);
    Ok((
        attestation.aggregate == expected_sum(readings, lost),
        uplink,
        downlink,
    ))
}

fn primitives() -> BTreeMap<&'static str, Value> {
    let reps = 1000;
    let mut samples = BTreeMap::new();
    let message = [0x5a_u8; 128];

    // Classical.
    samples.insert(
        "x25519_keygen",
        json!(time(reps, || DhKey::generate().unwrap())),
    );
    let (alice, bob) = (DhKey::generate().unwrap(), DhKey::generate().unwrap());
    let bob_public = bob.public_key();
    samples.insert(
        "x25519_agree",
        json!(time(reps, || alice.agree(&bob_public).unwrap())),
    );
    let ed = Ed25519Identity::generate().unwrap();
    let ed_verifier = ed.verifier();
    let ed_signature = ed.sign(&message);
    samples.insert("ed25519_sign", json!(time(reps, || ed.sign(&message))));
    samples.insert(
        "ed25519_verify",
        json!(time(reps, || assert!(
            ed_verifier.verify(&message, &ed_signature)
        ))),
    );

    // Thirty-one signatures, as a sensor of a 32-member cluster verifies
    // them twice in an aggregation of the classical protocol.
    let signers: Vec<Ed25519Identity> = (0..31)
        .map(|_| Ed25519Identity::generate().unwrap())
        .collect();
    let batch_verifiers: Vec<_> = signers.iter().map(Ed25519Identity::verifier).collect();
    let batch_signatures: Vec<Vec<u8>> = signers.iter().map(|s| s.sign(&message)).collect();
    samples.insert(
        "ed25519_verify_batch_31",
        json!(time(reps, || {
            assert!(verify_batch(
                &[message.as_slice(); 31],
                &batch_signatures
                    .iter()
                    .map(Vec::as_slice)
                    .collect::<Vec<_>>(),
                &batch_verifiers.iter().collect::<Vec<_>>(),
            ))
        })),
    );

    // Post-quantum, as GarudaNet uses it.
    samples.insert(
        "ml_kem_512_keygen",
        json!(time(reps, MlKem512Decapsulator::generate)),
    );
    let decapsulator = MlKem512Decapsulator::generate();
    let kem_public = decapsulator.public_key_bytes().unwrap();
    samples.insert(
        "ml_kem_512_encaps",
        json!(time(reps, || ml_kem_512_encapsulate(&kem_public).unwrap())),
    );
    // Decapsulate-and-erase is single use: key generation and encapsulation
    // happen outside the timer.
    let mut decaps = Vec::with_capacity(reps);
    for _ in 0..reps {
        let mut key = MlKem512Decapsulator::generate();
        let public = key.public_key_bytes().unwrap();
        let (ciphertext, _) = ml_kem_512_encapsulate(&public).unwrap();
        let start = Instant::now();
        let secret = key.decapsulate_and_erase(&ciphertext).unwrap();
        decaps.push(start.elapsed().as_nanos() as u64);
        std::hint::black_box(secret);
    }
    samples.insert("ml_kem_512_decaps_and_erase", json!(decaps));
    // ML-DSA signing uses rejection sampling: vary the message so that the
    // samples cover the number of iterations and not one path for one key.
    let mut counter = 0u64;
    let mut next_message = move || {
        counter += 1;
        let mut m = [0x5a_u8; 128];
        m[..8].copy_from_slice(&counter.to_le_bytes());
        m
    };
    let dsa44 = MlDsa44Identity::generate();
    let dsa44_signature = dsa44.sign(&message);
    let dsa44_verifier = dsa44.verifier();
    samples.insert(
        "ml_dsa_44_sign",
        json!(time(reps, || dsa44.sign(&next_message()))),
    );
    samples.insert(
        "ml_dsa_44_verify",
        json!(time(reps, || assert!(
            dsa44_verifier.verify(&message, &dsa44_signature)
        ))),
    );
    let dsa65 = MlDsa65Identity::generate();
    let dsa65_signature = dsa65.sign(&message);
    let dsa65_verifier = dsa65.verifier();
    samples.insert(
        "ml_dsa_65_sign",
        json!(time(reps, || dsa65.sign(&next_message()))),
    );
    samples.insert(
        "ml_dsa_65_verify",
        json!(time(reps, || assert!(
            dsa65_verifier.verify(&message, &dsa65_signature)
        ))),
    );

    // The hash-based checks that stand in for two of those verifications:
    // a sensor certificate against the anchor of a batch of 1,024, in place
    // of an ML-DSA-65 verification, and an advertised ML-KEM key against a
    // commitment to 256 generations, in place of an ML-DSA-44 verification.
    let mut chain = CommittedMaskKeys::generate(1, 1, KEY_TREE_HEIGHT).unwrap();
    let commitment = chain.commitment();
    let mut batch = vec![unissued_certificate(
        1,
        DeviceRole::Sensor,
        0,
        10_000,
        &dsa44,
        Some(commitment),
    )];
    let anchor = certify_in_batch(&mut batch);
    let certificate = batch.remove(0);
    let certified = certificate.signing_bytes();
    samples.insert(
        "merkle_certificate_verify",
        json!(time(reps, || assert!(
            anchor.verify(&certified, &certificate.pa_signature)
        ))),
    );
    let (key, path) = chain.key(1).unwrap();
    let committed_key = key.public_key_bytes().unwrap();
    samples.insert(
        "committed_key_verify",
        json!(time(reps, || assert!(commitment.verify(
            1,
            1,
            &committed_key,
            &path
        )))),
    );
    // A device that stores only the leaves of its key tree computes the
    // path from them when it advertises: 255 hashes.
    let (_, _, leaves) = chain.state();
    let leaves = leaves.to_vec();
    samples.insert(
        "committed_path_from_leaves",
        json!(time(reps, || path_from_leaves(KEY_TREE_HEIGHT, &leaves, 0)
            .unwrap())),
    );
    // What a sensor does once, when it is provisioned: 256 ML-KEM key
    // generations and the tree over them.
    samples.insert(
        "committed_keys_generate",
        json!(time(30, || CommittedMaskKeys::generate(
            1,
            1,
            KEY_TREE_HEIGHT
        )
        .unwrap())),
    );
    samples
}

fn joins() -> Value {
    // ML-DSA signing is deterministic and its running time depends on the
    // key and the message, so a join with one fixed set of identities times
    // one draw of the rejection loop over and over. Every repetition
    // therefore uses fresh identities and certificates, generated outside
    // the timer, on both sides.
    let reps = 300;
    let revoked = BTreeSet::new();
    let (mut pq_ns, mut classical_ns) = (Vec::with_capacity(reps), Vec::with_capacity(reps));
    let (mut pq_sizes, mut classical_sizes) = ([0usize; 4], [0usize; 4]);
    let (mut pq_certificates, mut classical_certificates) = ([0usize; 2], [0usize; 2]);
    let mut merkle_ns = Vec::with_capacity(reps);
    let (mut merkle_sizes, mut merkle_certificates) = ([0usize; 4], [0usize; 2]);
    // The commitment a sensor's certificate carries when its generation
    // keys are committed. Its value does not affect the join.
    let commitment = KeyCommitment {
        first_generation: 1,
        height: KEY_TREE_HEIGHT,
        root: [0x3c; 32],
    };
    for rep in 0..reps {
        let mut join_nonce = [0u8; 32];
        join_nonce[..8].copy_from_slice(&(rep as u64).to_le_bytes());

        let pq_pa = MlDsa65Identity::generate();
        let pq_pa_verifier = MlDsa65Verifier::from_signing_key(&pq_pa);
        let pq_gateway = MlDsa65Identity::generate();
        let pq_gateway_certificate =
            issue_ml_dsa_certificate(100, DeviceRole::Gateway, 0, 10_000, &pq_gateway, &pq_pa);
        let pq_sensor = MlDsa44Identity::generate();
        let pq_sensor_certificate =
            issue_ml_dsa_certificate(1, DeviceRole::Sensor, 0, 10_000, &pq_sensor, &pq_pa);
        let pq_parameters = JoinParameters {
            cluster: ClusterConfig::default(),
            suite_id: 0x01,
        };
        pq_certificates = [
            pq_sensor_certificate.encode().unwrap().len(),
            pq_gateway_certificate.encode().unwrap().len(),
        ];
        let start = Instant::now();
        let (sensor, m1) = SensorJoin::begin(pq_sensor_certificate, 1, join_nonce).unwrap();
        let (gateway, m2) = gateway_accept_request(
            &m1,
            1,
            &revoked,
            &pq_pa_verifier,
            &pq_gateway_certificate,
            &pq_gateway,
            pq_parameters.clone(),
        )
        .unwrap();
        let (sensor, m3) = sensor
            .handle_response(&m2, 1, &revoked, &pq_pa_verifier, &pq_sensor)
            .unwrap();
        let (gateway, m4) = gateway.handle_confirmation(&m3).unwrap();
        let keys = sensor.handle_roster_ack(&m4).unwrap();
        pq_ns.push(start.elapsed().as_nanos() as u64);
        assert_eq!(keys, gateway.keys);
        pq_sizes = [m1.len(), m2.len(), m3.len(), m4.len()];

        // The same join with both certificates certified in a batch of
        // 1,024 and judged against its anchor.
        let merkle_gateway = MlDsa65Identity::generate();
        let merkle_sensor = MlDsa44Identity::generate();
        let mut batch = vec![
            unissued_certificate(
                1,
                DeviceRole::Sensor,
                0,
                10_000,
                &merkle_sensor,
                Some(commitment),
            ),
            unissued_certificate(100, DeviceRole::Gateway, 0, 10_000, &merkle_gateway, None),
        ];
        let anchor = certify_in_batch(&mut batch);
        let merkle_gateway_certificate = batch.pop().unwrap();
        let merkle_sensor_certificate = batch.pop().unwrap();
        merkle_certificates = [
            merkle_sensor_certificate.encode().unwrap().len(),
            merkle_gateway_certificate.encode().unwrap().len(),
        ];
        let start = Instant::now();
        let (sensor, m1) = SensorJoin::begin(merkle_sensor_certificate, 1, join_nonce).unwrap();
        let (gateway, m2) = gateway_accept_request(
            &m1,
            1,
            &revoked,
            &anchor,
            &merkle_gateway_certificate,
            &merkle_gateway,
            pq_parameters.clone(),
        )
        .unwrap();
        let (sensor, m3) = sensor
            .handle_response(&m2, 1, &revoked, &anchor, &merkle_sensor)
            .unwrap();
        let (gateway, m4) = gateway.handle_confirmation(&m3).unwrap();
        let keys = sensor.handle_roster_ack(&m4).unwrap();
        merkle_ns.push(start.elapsed().as_nanos() as u64);
        assert_eq!(keys, gateway.keys);
        merkle_sizes = [m1.len(), m2.len(), m3.len(), m4.len()];

        let pa = Ed25519Identity::generate().unwrap();
        let pa_verifier = pa.verifier();
        let gateway = Ed25519Identity::generate().unwrap();
        let gateway_certificate =
            classical_join::issue_certificate(100, DeviceRole::Gateway, 0, 10_000, &gateway, &pa);
        let sensor = Ed25519Identity::generate().unwrap();
        let sensor_certificate =
            classical_join::issue_certificate(1, DeviceRole::Sensor, 0, 10_000, &sensor, &pa);
        let parameters = JoinParameters {
            cluster: ClusterConfig::default(),
            suite_id: classical_join::BASELINE_SUITE,
        };
        classical_certificates = [
            sensor_certificate.encode().unwrap().len(),
            gateway_certificate.encode().unwrap().len(),
        ];
        let start = Instant::now();
        let (sensor_state, m1) =
            classical_join::SensorJoin::begin(sensor_certificate, join_nonce).unwrap();
        let (gateway_state, m2) = classical_join::gateway_accept_request(
            &m1,
            1,
            &revoked,
            &pa_verifier,
            &gateway_certificate,
            &gateway,
            parameters,
        )
        .unwrap();
        let (sensor_state, m3) = sensor_state
            .handle_response(&m2, 1, &revoked, &pa_verifier, &sensor)
            .unwrap();
        let (gateway_keys, m4) = gateway_state.handle_confirmation(&m3).unwrap();
        let keys = sensor_state.handle_roster_ack(&m4).unwrap();
        classical_ns.push(start.elapsed().as_nanos() as u64);
        assert_eq!(keys, gateway_keys);
        classical_sizes = [m1.len(), m2.len(), m3.len(), m4.len()];
    }
    json!({
        "garudanet": {
            "messages": pq_sizes,
            "total_bytes": pq_sizes.iter().sum::<usize>(),
            "sensor_certificate_bytes": pq_certificates[0],
            "gateway_certificate_bytes": pq_certificates[1],
            "ns": pq_ns,
        },
        "garudanet_merkle": {
            "messages": merkle_sizes,
            "total_bytes": merkle_sizes.iter().sum::<usize>(),
            "sensor_certificate_bytes": merkle_certificates[0],
            "gateway_certificate_bytes": merkle_certificates[1],
            "anchor_height": ANCHOR_HEIGHT,
            "key_commitment_bytes": KeyCommitment::ENCODED_BYTES,
            "ns": merkle_ns,
        },
        "classical": {
            "messages": classical_sizes,
            "total_bytes": classical_sizes.iter().sum::<usize>(),
            "sensor_certificate_bytes": classical_certificates[0],
            "gateway_certificate_bytes": classical_certificates[1],
            "ns": classical_ns,
        },
    })
}

/// What GarudaNet's link costs a sensor for one epoch of objects of the
/// given sizes: sealing every uplink frame and authenticating and
/// reassembling every downlink frame. The epoch measurements leave the link
/// out on both sides; this puts a number on what that leaves out. The
/// baseline's objects are carried under GarudaNet's object kinds, which the
/// link treats as labels.
fn link_cost(uplink: &[usize], downlink: &[usize]) -> Value {
    const UP_KINDS: [ObjectKind; 5] = [
        ObjectKind::ShareDeal,
        ObjectKind::MaskedInput,
        ObjectKind::RosterEchoes,
        ObjectKind::UnmaskRelease,
        ObjectKind::UnmaskRelease,
    ];
    const DOWN_KINDS: [ObjectKind; 4] = [
        ObjectKind::EpochAdvert,
        ObjectKind::ShareDeliveries,
        ObjectKind::SurvivorRoster,
        ObjectKind::EchoRelay,
    ];
    assert!(uplink.len() <= UP_KINDS.len() && downlink.len() == DOWN_KINDS.len());
    let (up_key, down_key) = (random_seed(), random_seed());
    let up_key: [u8; 16] = up_key[..16].try_into().unwrap();
    let down_key: [u8; 16] = down_key[..16].try_into().unwrap();
    let mut sensor_tx = ObjectSender::new(1, 1, UPLINK, 0);
    let mut gateway_tx = ObjectSender::new(1, 100, DOWNLINK, 0);
    let mut sensor_rx = ObjectReceiver::new(1, 100, DOWNLINK, 0, 16_000);
    let up_objects: Vec<Vec<u8>> = uplink.iter().map(|len| vec![0xa5u8; *len]).collect();
    let down_objects: Vec<Vec<u8>> = downlink.iter().map(|len| vec![0x5au8; *len]).collect();
    let mut samples = Vec::new();
    let (mut sealed, mut opened) = (0, 0);
    for epoch in 1..=200u32 {
        gateway_tx.start_epoch(epoch).unwrap();
        let down_frames: Vec<Vec<u8>> = down_objects
            .iter()
            .zip(DOWN_KINDS)
            .flat_map(|(object, kind)| gateway_tx.seal_object(&down_key, kind, object).unwrap())
            .collect();
        sensor_tx.start_epoch(epoch).unwrap();
        let start = Instant::now();
        sealed = 0;
        for (object, kind) in up_objects.iter().zip(UP_KINDS) {
            sealed += sensor_tx.seal_object(&up_key, kind, object).unwrap().len();
        }
        let mut completed = 0;
        for frame in &down_frames {
            if sensor_rx.accept(&down_key, frame).unwrap().is_some() {
                completed += 1;
            }
        }
        samples.push(start.elapsed().as_nanos() as u64);
        assert_eq!(completed, downlink.len());
        opened = down_frames.len();
    }
    json!({"frames_sealed": sealed, "frames_opened": opened, "ns": samples})
}

fn key_setup() -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (members, reps) in [(8usize, 20usize), (16, 10), (32, 6)] {
        let authority = MlDsa65Identity::generate();
        let pq_identities: BTreeMap<NodeId, MlDsa44Identity> = (1..=members as NodeId)
            .map(|id| (id, MlDsa44Identity::generate()))
            .collect();
        let certificates: Vec<_> = pq_identities
            .iter()
            .map(|(id, identity)| {
                issue_ml_dsa_certificate(*id, DeviceRole::Sensor, 0, 10_000, identity, &authority)
            })
            .collect();
        let signed_certificate_bytes: usize = certificates
            .iter()
            .map(|certificate| certificate.encode().unwrap().len())
            .sum();
        let pq_directory = PeerDirectory::verified(
            certificates.clone(),
            1,
            &BTreeSet::new(),
            &authority.verifier(),
        )
        .unwrap();

        // The same cluster with its certificates certified in a batch of
        // 1,024 and every sensor's generation keys committed.
        let mut chains: BTreeMap<NodeId, CommittedMaskKeys> = (1..=members as NodeId)
            .map(|id| {
                (
                    id,
                    CommittedMaskKeys::generate(id, 1, KEY_TREE_HEIGHT).unwrap(),
                )
            })
            .collect();
        let mut merkle_certificates: Vec<_> = pq_identities
            .iter()
            .map(|(id, identity)| {
                unissued_certificate(
                    *id,
                    DeviceRole::Sensor,
                    0,
                    10_000,
                    identity,
                    Some(chains[id].commitment()),
                )
            })
            .collect();
        let anchor = certify_in_batch(&mut merkle_certificates);
        let merkle_certificate_bytes: usize = merkle_certificates
            .iter()
            .map(|certificate| certificate.encode().unwrap().len())
            .sum();
        let merkle_directory =
            PeerDirectory::verified(merkle_certificates.clone(), 1, &BTreeSet::new(), &anchor)
                .unwrap();
        // What it costs a device to check the certificates of its cluster.
        let directory_reps = 20;
        let (mut signed_directory_ns, mut merkle_directory_ns) = (Vec::new(), Vec::new());
        // The authority's verifying key is decoded once, outside the timer,
        // as the anchor is at hand outside it.
        let authority_verifier = authority.verifier();
        for _ in 0..directory_reps {
            // The copies are made outside the timers.
            let (signed_input, merkle_input) = (certificates.clone(), merkle_certificates.clone());
            let start = Instant::now();
            PeerDirectory::verified(signed_input, 1, &BTreeSet::new(), &authority_verifier)
                .unwrap();
            signed_directory_ns.push(start.elapsed().as_nanos() as u64);
            let start = Instant::now();
            PeerDirectory::verified(merkle_input, 1, &BTreeSet::new(), &anchor).unwrap();
            merkle_directory_ns.push(start.elapsed().as_nanos() as u64);
        }
        let identities: BTreeMap<NodeId, Ed25519Identity> = (1..=members as NodeId)
            .map(|id| (id, Ed25519Identity::generate().unwrap()))
            .collect();
        let directory = ClassicalDirectory::new(
            identities
                .iter()
                .map(|(id, identity)| (*id, identity.verifier()))
                .collect(),
        )
        .unwrap();

        let (mut pq_ns, mut classical_ns, mut committed_ns) = (Vec::new(), Vec::new(), Vec::new());
        let (mut pq_bytes, mut classical_bytes, mut committed_bytes) = (None, None, None);
        let mut pairs = 0;
        for rep in 0..reps {
            let start = Instant::now();
            let (roots, bytes) =
                establish_pairwise_roots(1, 1, &pq_directory, &pq_identities).unwrap();
            pq_ns.push(start.elapsed().as_nanos() as u64);
            pairs = roots.values().map(|r| r.peers().len()).sum::<usize>() / 2;
            pq_bytes = Some(bytes);
            // Every repetition is the next generation: a finished one has
            // destroyed its key.
            let start = Instant::now();
            let (roots, bytes) = establish_pairwise_roots_committed(
                1,
                1 + rep as u32,
                &merkle_directory,
                &pq_identities,
                &mut chains,
            )
            .unwrap();
            committed_ns.push(start.elapsed().as_nanos() as u64);
            assert_eq!(
                roots.values().map(|r| r.peers().len()).sum::<usize>() / 2,
                pairs
            );
            committed_bytes = Some(bytes);
            let start = Instant::now();
            let (roots, bytes) = establish_classical_roots(1, 1, &directory, &identities).unwrap();
            classical_ns.push(start.elapsed().as_nanos() as u64);
            assert_eq!(
                roots.values().map(|r| r.peers().len()).sum::<usize>() / 2,
                pairs
            );
            classical_bytes = Some(bytes);
        }
        let (pq, classical) = (pq_bytes.unwrap(), classical_bytes.unwrap());
        let committed = committed_bytes.unwrap();
        out.insert(
            members.to_string(),
            json!({
                "pairs": pairs,
                "garudanet": {
                    "adverts": pq.adverts, "bundles": pq.bundles, "deliveries": pq.deliveries,
                    "confirmations": pq.confirmations,
                    "uplink_bytes": pq.uplink(), "downlink_bytes": pq.downlink(members),
                    "ns": pq_ns,
                    "certificate_bytes": signed_certificate_bytes,
                    "directory_verify_ns": signed_directory_ns,
                },
                "garudanet_committed": {
                    "adverts": committed.adverts, "bundles": committed.bundles,
                    "deliveries": committed.deliveries,
                    "confirmations": committed.confirmations,
                    "uplink_bytes": committed.uplink(),
                    "downlink_bytes": committed.downlink(members),
                    "ns": committed_ns,
                    "certificate_bytes": merkle_certificate_bytes,
                    "directory_verify_ns": merkle_directory_ns,
                    "anchor_height": ANCHOR_HEIGHT,
                    "key_tree_height": KEY_TREE_HEIGHT,
                },
                "classical": {
                    "adverts": classical.adverts, "confirmations": classical.confirmations,
                    "uplink_bytes": classical.uplink(), "downlink_bytes": classical.downlink(members),
                    "ns": classical_ns,
                },
            }),
        );
    }
    out
}

fn epochs() -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for members in [8usize, 16, 32] {
        let threshold = threshold_for(members);
        let readings = readings(members);

        let gateway = MlDsa65Identity::generate();
        let gateway_verifier = gateway.verifier();
        let mut nodes = garudanet_cluster(members, threshold);
        let mut aggregator =
            Aggregator::new(1, 1, 1..=members as NodeId, threshold, DIMENSIONS, [0; 32]).unwrap();

        let identities: BTreeMap<NodeId, Ed25519Identity> = (1..=members as NodeId)
            .map(|id| (id, Ed25519Identity::generate().unwrap()))
            .collect();
        let directory = ClassicalDirectory::new(
            identities
                .iter()
                .map(|(id, identity)| (*id, identity.verifier()))
                .collect(),
        )
        .unwrap();
        let mut users: Vec<User<'_>> = identities
            .iter()
            .map(|(id, identity)| User::new(*id, 1, threshold, identity, &directory).unwrap())
            .collect();
        let mut server = Server::new(1, 1..=members as NodeId, threshold, DIMENSIONS).unwrap();

        let mut epoch: Epoch = 0;
        for dropouts in [0, members - threshold] {
            let lost: BTreeSet<NodeId> =
                ((members - dropouts + 1) as NodeId..=members as NodeId).collect();
            let expected = expected_sum(&readings, &lost);
            let (mut pq_times, mut classical_times) = (Times::default(), Times::default());
            let (mut pq_exact, mut classical_exact) = (true, true);
            let (mut pq_objects, mut classical_objects) = (None, None);
            for _ in 0..EPOCHS_PER_CASE {
                epoch += 1;
                let (exact, uplink, downlink) = garudanet_epoch(
                    &mut nodes,
                    &mut aggregator,
                    &gateway,
                    &gateway_verifier,
                    epoch,
                    &readings,
                    &lost,
                    &mut pq_times,
                )
                .unwrap();
                pq_exact &= exact;
                pq_objects = Some((uplink, downlink));

                let mut server_ns = 0;
                let outcome = run_epoch(
                    &mut users,
                    &mut server,
                    epoch,
                    &readings,
                    &lost,
                    |id, step, ns| classical_times.step(id, step, ns),
                    |ns| server_ns = ns,
                )
                .unwrap();
                classical_times.end_epoch(&lost, server_ns);
                classical_exact &= outcome.aggregate == expected;
                classical_objects = Some((outcome.bytes.uplink, outcome.bytes.downlink));
            }
            let (pq_up, pq_down) = pq_objects.unwrap();
            let (classical_up, classical_down) = classical_objects.unwrap();
            if dropouts == 0 {
                // The article's per-epoch table is computed from these
                // formulas; the objects measured here must agree with it.
                let echoes = (members - 1) * RosterEcho::ENCODED_BYTES;
                assert_eq!(
                    pq_up,
                    [
                        ShareDeal::encoded_len(members),
                        Submission::encoded_len(DIMENSIONS),
                        echoes,
                        UnmaskRelease::encoded_len(members),
                    ]
                );
                assert_eq!(
                    pq_down,
                    [
                        10,
                        share_deliveries_len(members),
                        SurvivorRoster::ENCODED_BYTES + 2 + 3_309,
                        echoes,
                    ]
                );
            }
            let mut pq = pq_times.json();
            pq["exact"] = json!(pq_exact);
            pq["uplink"] = framing(&pq_up);
            pq["downlink"] = framing(&pq_down);
            pq["sensor_link"] = link_cost(&pq_up, &pq_down);
            let mut classical = classical_times.json();
            classical["exact"] = json!(classical_exact);
            classical["uplink"] = framing(&classical_up);
            classical["downlink"] = framing(&classical_down);
            classical["sensor_link"] = link_cost(&classical_up, &classical_down);
            out.insert(
                format!("n{members}_d{dropouts}"),
                json!({
                    "members": members, "threshold": threshold,
                    "collusion_bound": collusion_bound(members, threshold),
                    "dropouts": dropouts, "epochs": EPOCHS_PER_CASE,
                    "garudanet": pq, "classical": classical,
                }),
            );
        }
    }
    out
}

/// Height of a cluster's subtree: up to 63 sensors and their gateway.
const CLUSTER_HEIGHT: u8 = 6;

/// The batch of 1,024 laid out by cluster, measured apart (`--cluster`):
/// the join with both certificates carried under the cluster's anchor,
/// against the join under the batch's anchor, and what a sensor is given
/// and checks to know the certificates of a 32-sensor cluster, in four
/// forms: signed, whole proofs, cluster proofs, and the cluster given whole
/// with no proofs.
fn cluster_report() -> Value {
    let revoked = BTreeSet::new();
    let commitment = KeyCommitment {
        first_generation: 1,
        height: KEY_TREE_HEIGHT,
        root: [0x3c; 32],
    };
    let parameters = JoinParameters {
        cluster: ClusterConfig::default(),
        suite_id: 0x01,
    };
    let short = |certificate: &garudanet::join::DeviceCertificate| {
        let mut short = certificate.clone();
        short.pa_signature = cluster_proof(&certificate.pa_signature, CLUSTER_HEIGHT).unwrap();
        short
    };
    let reps = 300;
    let (mut whole_ns, mut cluster_ns) = (Vec::new(), Vec::new());
    let (mut whole_sizes, mut cluster_sizes) = ([0usize; 4], [0usize; 4]);
    let mut certificate_sizes = [0usize; 4];
    for rep in 0..reps {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&(rep as u64).to_le_bytes());
        let gateway = MlDsa65Identity::generate();
        let sensor = MlDsa44Identity::generate();
        // Sixteen clusters of one batch; the first holds the gateway and
        // the sensor, the others one device each.
        let filler = MlDsa44Identity::generate();
        let mut clusters = vec![vec![
            unissued_certificate(100, DeviceRole::Gateway, 0, 10_000, &gateway, None),
            unissued_certificate(1, DeviceRole::Sensor, 0, 10_000, &sensor, Some(commitment)),
        ]];
        for other in 1..16u16 {
            clusters.push(vec![unissued_certificate(
                1_000 + other,
                DeviceRole::Sensor,
                0,
                10_000,
                &filler,
                None,
            )]);
        }
        let batch =
            issue_clustered_certificates(ANCHOR_HEIGHT, CLUSTER_HEIGHT, &mut clusters).unwrap();
        let (gateway_whole, sensor_whole) = (clusters[0][0].clone(), clusters[0][1].clone());
        let cluster = batch
            .cluster_anchor(
                &sensor_whole.signing_bytes(),
                &sensor_whole.pa_signature,
                CLUSTER_HEIGHT,
            )
            .unwrap();
        let (gateway_short, sensor_short) = (short(&gateway_whole), short(&sensor_whole));
        certificate_sizes = [
            sensor_whole.encode().unwrap().len(),
            gateway_whole.encode().unwrap().len(),
            sensor_short.encode().unwrap().len(),
            gateway_short.encode().unwrap().len(),
        ];
        let mut forms = [
            (
                &batch,
                sensor_whole,
                &gateway_whole,
                &mut whole_ns,
                &mut whole_sizes,
            ),
            (
                &cluster,
                sensor_short,
                &gateway_short,
                &mut cluster_ns,
                &mut cluster_sizes,
            ),
        ];
        // The form measured first alternates.
        if rep % 2 == 1 {
            forms.swap(0, 1);
        }
        for (anchor, sensor_certificate, gateway_certificate, ns, sizes) in forms {
            let start = Instant::now();
            let (state, m1) = SensorJoin::begin(sensor_certificate, 1, nonce).unwrap();
            let (gateway_state, m2) = gateway_accept_request(
                &m1,
                1,
                &revoked,
                anchor,
                gateway_certificate,
                &gateway,
                parameters.clone(),
            )
            .unwrap();
            let (state, m3) = state
                .handle_response(&m2, 1, &revoked, anchor, &sensor)
                .unwrap();
            let (gateway_state, m4) = gateway_state.handle_confirmation(&m3).unwrap();
            let keys = state.handle_roster_ack(&m4).unwrap();
            ns.push(start.elapsed().as_nanos() as u64);
            assert_eq!(keys, gateway_state.keys);
            *sizes = [m1.len(), m2.len(), m3.len(), m4.len()];
        }
    }

    // The certificates of a cluster of 32 sensors and their gateway.
    let members = 32usize;
    let authority = MlDsa65Identity::generate();
    let authority_verifier = authority.verifier();
    let identities: Vec<MlDsa44Identity> =
        (0..members).map(|_| MlDsa44Identity::generate()).collect();
    let unissued = |id: usize| {
        unissued_certificate(
            id as NodeId + 1,
            DeviceRole::Sensor,
            0,
            10_000,
            &identities[id],
            Some(commitment),
        )
    };
    let signed: Vec<_> = (0..members)
        .map(|id| {
            let mut certificate = unissued(id);
            certificate.issue(&authority);
            certificate
        })
        .collect();
    let mut clusters = vec![
        (0..members)
            .map(unissued)
            .chain([unissued_certificate(
                100,
                DeviceRole::Gateway,
                0,
                10_000,
                &MlDsa65Identity::generate(),
                None,
            )])
            .collect::<Vec<_>>(),
    ];
    let filler = MlDsa44Identity::generate();
    for other in 1..16u16 {
        clusters.push(vec![unissued_certificate(
            1_000 + other,
            DeviceRole::Sensor,
            0,
            10_000,
            &filler,
            None,
        )]);
    }
    let batch = issue_clustered_certificates(ANCHOR_HEIGHT, CLUSTER_HEIGHT, &mut clusters).unwrap();
    let whole: Vec<_> = clusters[0][..members].to_vec();
    let cluster = batch
        .cluster_anchor(
            &whole[0].signing_bytes(),
            &whole[0].pa_signature,
            CLUSTER_HEIGHT,
        )
        .unwrap();
    let with_cluster_proofs: Vec<_> = whole.iter().map(short).collect();
    let given_whole: Vec<ClusterLeaf> = clusters[0]
        .iter()
        .map(|certificate| {
            if certificate.role == DeviceRole::Sensor {
                let mut bare = certificate.clone();
                bare.pa_signature.clear();
                ClusterLeaf::Certificate(bare)
            } else {
                ClusterLeaf::Other(certificate_leaf(certificate))
            }
        })
        .collect();
    let bytes = |certificates: &[garudanet::join::DeviceCertificate]| -> usize {
        certificates.iter().map(|c| c.encode().unwrap().len()).sum()
    };
    let given_whole_bytes: usize = given_whole
        .iter()
        .map(|leaf| match leaf {
            ClusterLeaf::Certificate(certificate) => certificate.encode().unwrap().len(),
            ClusterLeaf::Other(_) => 32,
        })
        .sum();
    let mut ns: [Vec<u64>; 4] = Default::default();
    // Each form is given its own copy of the certificates, made outside the
    // timer, and the order of the four rotates from one repetition to the
    // next, so that none is measured on a warmer machine than the others.
    for rep in 0..40usize {
        for turn in 0..4 {
            let form = (rep + turn) % 4;
            let elapsed = match form {
                0 => {
                    let input = signed.clone();
                    let start = Instant::now();
                    PeerDirectory::verified(input, 1, &revoked, &authority_verifier).unwrap();
                    start.elapsed()
                }
                1 => {
                    let input = whole.clone();
                    let start = Instant::now();
                    PeerDirectory::verified(input, 1, &revoked, &batch).unwrap();
                    start.elapsed()
                }
                2 => {
                    let input = with_cluster_proofs.clone();
                    let start = Instant::now();
                    PeerDirectory::verified(input, 1, &revoked, &cluster).unwrap();
                    start.elapsed()
                }
                _ => {
                    let input = given_whole.clone();
                    let start = Instant::now();
                    PeerDirectory::verified_cluster(input, 1, &revoked, &cluster).unwrap();
                    start.elapsed()
                }
            };
            ns[form].push(elapsed.as_nanos() as u64);
        }
    }
    let [signed_ns, whole_dir_ns, cluster_dir_ns, given_ns] = ns;
    json!({
        "cluster_report_version": 2,
        "anchor_height": ANCHOR_HEIGHT,
        "cluster_height": CLUSTER_HEIGHT,
        "join": {
            "batch_anchor": {"messages": whole_sizes, "total_bytes": whole_sizes.iter().sum::<usize>(),
                             "sensor_certificate_bytes": certificate_sizes[0],
                             "gateway_certificate_bytes": certificate_sizes[1], "ns": whole_ns},
            "cluster_anchor": {"messages": cluster_sizes, "total_bytes": cluster_sizes.iter().sum::<usize>(),
                               "sensor_certificate_bytes": certificate_sizes[2],
                               "gateway_certificate_bytes": certificate_sizes[3], "ns": cluster_ns},
        },
        "directory": {
            "members": members,
            "signed": {"bytes": bytes(&signed), "verify_ns": signed_ns},
            "whole_proofs": {"bytes": bytes(&whole), "verify_ns": whole_dir_ns},
            "cluster_proofs": {"bytes": bytes(&with_cluster_proofs), "verify_ns": cluster_dir_ns},
            "given_whole": {"bytes": given_whole_bytes, "verify_ns": given_ns},
        },
    })
}

fn main() {
    if std::env::args().any(|argument| argument == "--cluster") {
        println!("{}", serde_json::to_string(&cluster_report()).unwrap());
        return;
    }
    let out = json!({
        "baseline_version": 3,
        "dimensions": DIMENSIONS,
        "frame_overhead_bytes": FRAME_OVERHEAD_BYTES,
        "primitive_ns": primitives(),
        "join": joins(),
        "key_setup": key_setup(),
        "epoch": epochs(),
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}
