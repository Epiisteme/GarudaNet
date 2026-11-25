//! Interoperability of the allocation-free mask-key establishment in
//! `garudanet-core` with the host sensors.
//!
//! Core sensors and host sensors establish pairwise roots with each other
//! over ML-KEM-512, with ML-DSA-44 signatures under PA-issued certificates,
//! every object crossing as bytes the way a relay would carry it. The roots
//! are then used for aggregation epochs against the host aggregator: the
//! sum is exact only if both implementations derived the same root for
//! every pair. Host adapters stand in for the protected key store, the
//! peer directory and the signature service. This is host evidence of
//! protocol logic, wire formats and buffer sizes, not a hardware
//! measurement.

#![cfg(feature = "pqc")]

use std::collections::{BTreeMap, BTreeSet};

use garudanet::{
    NodeId,
    aggregation::{
        OsEntropy, PairwiseRoots as HostRoots, SecAggNode, ShareDeal, Submission, UnmaskRelease,
    },
    crypto::hash,
    join::{DeviceCertificate, DeviceRole},
    mask_keys::{
        MaskKeyAdvert, MaskKeyBundle, MaskKeyConfirm, MaskKeyDelivery, MaskKeySetup,
        PeerDirectory as HostDirectory,
    },
    pqc::{
        MlDsa44Identity, MlDsa44Verifier, MlDsa65Identity, MlDsa65Verifier, MlKem512GenerationKey,
        ml_kem_512_encapsulate,
    },
    pqc_join::issue_ml_dsa_certificate,
    protocol::{Aggregator, AttestationSigner, AttestationVerifier},
    rounds::{decode_echoes, encode_echoes},
};
use garudanet_core::{
    AdvertOutcome, Digest, Entropy, Error, JoinSignatures, MASK_KEY_ADVERT_BYTES,
    MASK_KEY_CONFIRM_BYTES, MAX_MASK_KEY_DELIVERY_BYTES, ML_DSA_44_PUBLIC_KEY_BYTES,
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_KEM_512_CIPHERTEXT_BYTES, ML_KEM_512_PUBLIC_KEY_BYTES,
    MaskKeyStore, PairwiseRoots, PeerDirectory, Result, RootTable, SensorMaskKeys, SensorSecAgg,
    StagedRoots, VerifiedRoster, derive_pairwise_root, mask_key_bundle_len, mask_key_delivery_len,
};

const CLUSTER: u8 = 1;
const GENERATION: u32 = 3;

/// Host stand-in for the protected store of one mask-key generation: the
/// ML-KEM key, the pending shared secrets and the roots never leave it.
struct KemStore<const M: usize> {
    table: RootTable<M>,
    staged: StagedRoots<M>,
    key: Option<MlKem512GenerationKey>,
    attempt: u32,
    pending: BTreeMap<u16, [u8; 32]>,
}

impl<const M: usize> KemStore<M> {
    fn new(node: u16) -> Self {
        Self {
            table: RootTable::new(CLUSTER, GENERATION, node).unwrap(),
            staged: StagedRoots::new(),
            key: None,
            attempt: 0,
            pending: BTreeMap::new(),
        }
    }
}

impl<const M: usize> PairwiseRoots for KemStore<M> {
    fn cluster(&self) -> u8 {
        self.table.cluster()
    }
    fn generation(&self) -> u32 {
        self.table.generation()
    }
    fn node(&self) -> u16 {
        self.table.node()
    }
    fn peers(&self) -> u64 {
        self.table.peers()
    }
    fn derive(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
        self.table.derive(peer, parts, output)
    }
}

impl<const M: usize> MaskKeyStore for KemStore<M> {
    fn generate_mask_key(
        &mut self,
        public_key: &mut [u8; ML_KEM_512_PUBLIC_KEY_BYTES],
    ) -> Result<()> {
        let key = MlKem512GenerationKey::generate();
        public_key.copy_from_slice(&key.public_key_bytes().map_err(|_| Error::InvalidState)?);
        self.key = Some(key);
        self.attempt += 1;
        Ok(())
    }

    fn mask_key_attempt(&self) -> u32 {
        self.attempt
    }

    fn encapsulate_to(
        &mut self,
        peer: u16,
        peer_public_key: &[u8; ML_KEM_512_PUBLIC_KEY_BYTES],
        ciphertext: &mut [u8; ML_KEM_512_CIPHERTEXT_BYTES],
    ) -> Result<()> {
        let (wire, shared) =
            ml_kem_512_encapsulate(peer_public_key).map_err(|_| Error::Authentication)?;
        ciphertext.copy_from_slice(&wire);
        self.pending
            .insert(peer, shared.as_bytes().try_into().unwrap());
        Ok(())
    }

    fn decapsulate_from(
        &mut self,
        peer: u16,
        ciphertext: &[u8; ML_KEM_512_CIPHERTEXT_BYTES],
    ) -> Result<()> {
        let shared = self
            .key
            .as_ref()
            .ok_or(Error::InvalidState)?
            .decapsulate(ciphertext)
            .map_err(|_| Error::Authentication)?;
        self.pending
            .insert(peer, shared.as_bytes().try_into().unwrap());
        Ok(())
    }

    fn stage_root(&mut self, peer: u16, transcript: &Digest, low: u16, high: u16) -> Result<()> {
        let shared = self.pending.remove(&peer).ok_or(Error::InvalidState)?;
        self.staged
            .stage(peer, &derive_pairwise_root(&shared, transcript, low, high))
    }

    fn derive_staged(&mut self, peer: u16, parts: &[&[u8]], output: &mut [u8]) -> Result<()> {
        self.staged.derive(peer, parts, output)
    }

    fn commit_roots(&mut self) -> Result<()> {
        self.staged.commit(&mut self.table)
    }

    fn discard_staged_roots(&mut self) -> Result<()> {
        self.staged.discard();
        Ok(())
    }

    fn erase_mask_key(&mut self) -> Result<()> {
        if let Some(mut key) = self.key.take() {
            key.erase().map_err(|_| Error::KeyErasure)?;
        }
        self.pending.clear();
        Ok(())
    }

    fn mask_key_erased(&self) -> Result<bool> {
        Ok(self.key.is_none() && self.pending.is_empty())
    }
}

/// What a device keeps of the PA-verified certificates of its cluster.
struct Directory {
    members: u64,
    keys: BTreeMap<u16, Vec<u8>>,
    digests: BTreeMap<u16, Digest>,
}

impl Directory {
    fn from_certificates(certificates: &[DeviceCertificate]) -> Self {
        let mut directory = Self {
            members: 0,
            keys: BTreeMap::new(),
            digests: BTreeMap::new(),
        };
        for certificate in certificates {
            let id = certificate.device_id;
            directory.members |= 1u64 << (id - 1);
            directory.keys.insert(id, certificate.verifying_key.clone());
            directory.digests.insert(
                id,
                hash(&[
                    b"EPICWSN-v1/certificate-digest",
                    &certificate.encode().unwrap(),
                ]),
            );
        }
        directory
    }
}

impl PeerDirectory for Directory {
    fn members(&self) -> u64 {
        self.members
    }
    fn verifying_key(&self, node: u16) -> Result<&[u8]> {
        self.keys.get(&node).map(Vec::as_slice).ok_or(Error::Roster)
    }
    fn certificate_digest(&self, node: u16) -> Result<Digest> {
        self.digests.get(&node).copied().ok_or(Error::Roster)
    }
}

/// Host stand-in for a sensor's ML-DSA service.
struct Signatures<'a> {
    identity: &'a MlDsa44Identity,
}

impl JoinSignatures for Signatures<'_> {
    fn verify(&mut self, key: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<()> {
        let message = message.concat();
        let valid = match key.len() {
            ML_DSA_44_PUBLIC_KEY_BYTES => MlDsa44Verifier::from_public_key_bytes(key)
                .map(|verifier| verifier.verify(&message, signature)),
            ML_DSA_65_PUBLIC_KEY_BYTES => MlDsa65Verifier::from_public_key_bytes(key)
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

struct OsRandom;

impl Entropy for OsRandom {
    fn fill(&mut self, output: &mut [u8]) -> Result<()> {
        garudanet::crypto::os_random(output).map_err(|_| Error::EntropyHealth)
    }
}

struct Fixture {
    identities: Vec<MlDsa44Identity>,
    host_directory: HostDirectory,
    directory: Directory,
}

fn fixture(count: NodeId) -> Fixture {
    let authority = MlDsa65Identity::generate();
    let identities: Vec<MlDsa44Identity> =
        (0..count).map(|_| MlDsa44Identity::generate()).collect();
    let certificates: Vec<DeviceCertificate> = (1..=count)
        .map(|id| {
            issue_ml_dsa_certificate(
                id,
                DeviceRole::Sensor,
                0,
                10_000,
                &identities[usize::from(id) - 1],
                &authority,
            )
        })
        .collect();
    Fixture {
        host_directory: HostDirectory::verified(
            certificates.iter().cloned(),
            1,
            &BTreeSet::new(),
            &authority.verifier(),
        )
        .unwrap(),
        directory: Directory::from_certificates(&certificates),
        identities,
    }
}

/// A core sensor in the middle of establishment.
struct CoreSide<const M: usize> {
    machine: SensorMaskKeys<M>,
    store: KemStore<M>,
    bundle: Vec<u8>,
    bundle_len: usize,
}

enum Side<const M: usize> {
    Core(Box<CoreSide<M>>),
    Host(Box<MaskKeySetup>),
}

/// What every sensor holds once establishment is complete.
enum Rooted<const M: usize> {
    Core(Box<KemStore<M>>),
    Host(HostRoots),
}

/// Runs one establishment among `count` sensors. `is_core` chooses which
/// run the embedded core. Every object crosses as bytes.
fn establish<const M: usize>(
    f: &Fixture,
    count: NodeId,
    is_core: impl Fn(NodeId) -> bool,
) -> Vec<Rooted<M>> {
    let mut sides: Vec<Side<M>> = Vec::new();
    let mut adverts: Vec<Vec<u8>> = Vec::new();
    for id in 1..=count {
        let identity = &f.identities[usize::from(id) - 1];
        if is_core(id) {
            let mut store = KemStore::new(id);
            let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
            let (machine, len) = SensorMaskKeys::begin(
                &f.directory,
                &mut store,
                &mut Signatures { identity },
                &mut advert,
            )
            .unwrap();
            assert_eq!(len, MASK_KEY_ADVERT_BYTES);
            let bundle = vec![0u8; machine.bundle_len()];
            adverts.push(advert.to_vec());
            sides.push(Side::Core(Box::new(CoreSide {
                machine,
                store,
                bundle,
                bundle_len: 0,
            })));
        } else {
            let (setup, advert) =
                MaskKeySetup::begin(id, CLUSTER, GENERATION, &f.host_directory, identity).unwrap();
            adverts.push(advert.encode().unwrap());
            sides.push(Side::Host(Box::new(setup)));
        }
    }
    // The host decodes what the core wrote and writes it back unchanged.
    for advert in &adverts {
        assert_eq!(
            MaskKeyAdvert::decode(advert).unwrap().encode().unwrap(),
            *advert
        );
    }

    // Every sensor receives every advertisement, its own included.
    let decoded: Vec<MaskKeyAdvert> = adverts
        .iter()
        .map(|advert| MaskKeyAdvert::decode(advert).unwrap())
        .collect();
    let mut bundles: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
    for (index, side) in sides.iter_mut().enumerate() {
        let id = index as NodeId + 1;
        let identity = &f.identities[index];
        match side {
            Side::Core(core) => {
                let core = &mut **core;
                let mut last = AdvertOutcome::Pending;
                for advert in adverts.iter().rev() {
                    let outcome = core
                        .machine
                        .accept_advert(
                            advert,
                            &f.directory,
                            &mut core.store,
                            &mut Signatures { identity },
                            &mut core.bundle,
                        )
                        .unwrap();
                    if outcome != AdvertOutcome::Own {
                        last = outcome;
                    }
                }
                let AdvertOutcome::Complete { bundle_len } = last else {
                    panic!("core sensor {id} did not complete its advertisements");
                };
                let recipients = usize::from(count - id);
                assert_eq!(
                    bundle_len,
                    if recipients == 0 {
                        0
                    } else {
                        mask_key_bundle_len(recipients)
                    }
                );
                core.bundle_len = bundle_len;
                if bundle_len > 0 {
                    bundles.insert(id, core.bundle[..bundle_len].to_vec());
                }
            }
            Side::Host(setup) => {
                setup.accept_adverts(&decoded, &f.host_directory).unwrap();
                let bundle = setup.encapsulate(&f.host_directory, identity).unwrap();
                if !bundle.entries.is_empty() {
                    bundles.insert(id, bundle.encode().unwrap());
                }
            }
        }
    }

    // The relay cuts every bundle into deliveries and carries the
    // confirmations back.
    let mut confirms: Vec<Vec<u8>> = Vec::new();
    for (sender, bundle) in &bundles {
        let bundle = MaskKeyBundle::decode(bundle).unwrap();
        assert_eq!(bundle.sender, *sender);
        for delivery in bundle.deliveries() {
            let wire = delivery.encode().unwrap();
            assert_eq!(wire.len(), mask_key_delivery_len(bundle.entries.len()));
            assert!(wire.len() <= MAX_MASK_KEY_DELIVERY_BYTES);
            let index = usize::from(delivery.recipient) - 1;
            match &mut sides[index] {
                Side::Core(core) => {
                    let core = &mut **core;
                    let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
                    core.machine
                        .accept_delivery(
                            &wire,
                            &f.directory,
                            &mut core.store,
                            &mut Signatures {
                                identity: &f.identities[index],
                            },
                            &mut confirm,
                        )
                        .unwrap();
                    confirms.push(confirm.to_vec());
                }
                Side::Host(setup) => {
                    let confirm = setup
                        .accept_delivery(
                            &MaskKeyDelivery::decode(&wire).unwrap(),
                            &f.host_directory,
                        )
                        .unwrap();
                    confirms.push(confirm.encode().to_vec());
                }
            }
        }
    }
    for confirm in &confirms {
        let decoded = MaskKeyConfirm::decode(confirm).unwrap();
        match &mut sides[usize::from(decoded.recipient) - 1] {
            Side::Core(core) => core
                .machine
                .accept_confirm(confirm, &mut core.store)
                .unwrap(),
            Side::Host(setup) => setup.accept_confirm(&decoded).unwrap(),
        }
    }

    sides
        .into_iter()
        .map(|side| match side {
            Side::Core(core) => {
                let CoreSide {
                    mut machine,
                    mut store,
                    ..
                } = *core;
                assert!(machine.is_complete());
                machine.finish(&mut store).unwrap();
                assert_eq!(store.mask_key_erased(), Ok(true));
                Rooted::Core(Box::new(store))
            }
            Side::Host(setup) => Rooted::Host(setup.finish().unwrap()),
        })
        .collect()
}

enum Sensor<const M: usize> {
    Core(Box<SensorSecAgg<M>>, Box<KemStore<M>>),
    Host(Box<SecAggNode>),
}

/// Runs one aggregation epoch on the established roots, objects as bytes,
/// and returns whether the aggregate is the sum of the survivors' readings.
fn epoch<const M: usize>(
    sensors: &mut [Sensor<M>],
    aggregator: &mut Aggregator,
    gateway: &MlDsa65Identity,
    epoch: u32,
    dropped: &BTreeSet<NodeId>,
) -> bool {
    let count = sensors.len();
    let reading = |id: usize| vec![10 * id as u32, 7];
    aggregator.advertise(epoch).unwrap();
    for sensor in sensors.iter_mut() {
        let deal = match sensor {
            Sensor::Core(machine, store) => {
                let mut out = vec![0u8; machine.deal_len()];
                machine
                    .deal(epoch, &mut **store, &mut OsRandom, &mut out)
                    .unwrap();
                out
            }
            Sensor::Host(node) => node.deal(epoch, &mut OsEntropy).unwrap().encode().unwrap(),
        };
        aggregator
            .accept_deal(ShareDeal::decode(&deal).unwrap())
            .unwrap();
    }
    let participants = aggregator.close_dealing().unwrap();
    let bitmap = participants
        .iter()
        .fold(0u64, |set, id| set | 1u64 << (id - 1));
    for (index, sensor) in sensors.iter_mut().enumerate() {
        let id = index as NodeId + 1;
        let deliveries = aggregator.deliveries_for(id).unwrap();
        let input = match sensor {
            Sensor::Core(machine, store) => {
                for delivery in &deliveries {
                    machine
                        .receive_share(&delivery.encode().unwrap(), &mut **store)
                        .unwrap();
                }
                let mut out = [0u8; 64];
                let len = machine
                    .mask(bitmap, &reading(index + 1), &mut **store, &mut out)
                    .unwrap();
                out[..len].to_vec()
            }
            Sensor::Host(node) => {
                for delivery in &deliveries {
                    node.receive_share(delivery).unwrap();
                }
                node.mask(&participants, &reading(index + 1))
                    .unwrap()
                    .encode()
                    .unwrap()
            }
        };
        if !dropped.contains(&id) {
            aggregator
                .submit(Submission::decode(id, &input).unwrap())
                .unwrap();
        }
    }
    let signed = aggregator.freeze_roster(gateway).unwrap().clone();
    let roster_object = signed.encode().unwrap();
    let gateway_key = gateway.public_key_bytes();
    let scratch = MlDsa44Identity::generate();
    let mut rosters = BTreeMap::new();
    for (index, sensor) in sensors.iter_mut().enumerate() {
        let id = index as NodeId + 1;
        if dropped.contains(&id) {
            continue;
        }
        let echoes = match sensor {
            Sensor::Core(machine, store) => {
                let roster = VerifiedRoster::verify(
                    &roster_object,
                    &gateway_key,
                    &mut Signatures { identity: &scratch },
                )
                .unwrap();
                let mut out = vec![0u8; 20 * count];
                let len = machine.echo(&roster, &mut **store, &mut out).unwrap();
                rosters.insert(id, roster);
                decode_echoes(&out[..len]).unwrap()
            }
            Sensor::Host(node) => node.echo(&signed.roster).unwrap(),
        };
        aggregator.relay_echoes(id, &echoes).unwrap();
    }
    for (index, sensor) in sensors.iter_mut().enumerate() {
        let id = index as NodeId + 1;
        if dropped.contains(&id) {
            continue;
        }
        let echoes = aggregator.echoes_for(id);
        let release = match sensor {
            Sensor::Core(machine, store) => {
                let mut out = vec![0u8; 64 + 35 * count];
                let len = machine
                    .release(
                        &rosters[&id],
                        &encode_echoes(&echoes),
                        &mut **store,
                        &mut out,
                    )
                    .unwrap();
                out[..len].to_vec()
            }
            Sensor::Host(node) => node
                .release(&signed.roster, &echoes)
                .unwrap()
                .encode()
                .unwrap(),
        };
        aggregator
            .accept_release(UnmaskRelease::decode(&release).unwrap())
            .unwrap();
    }
    let (attestation, _) = aggregator.finalize(gateway).unwrap();
    let expected: Vec<u32> = (0..2)
        .map(|dimension| {
            (1..=count)
                .filter(|id| !dropped.contains(&(*id as NodeId)))
                .map(|id| reading(id)[dimension])
                .sum()
        })
        .collect();
    aggregator.share_faults().is_empty() && attestation.aggregate == expected
}

fn sensors_from<const M: usize>(rooted: Vec<Rooted<M>>, threshold: usize) -> Vec<Sensor<M>> {
    rooted
        .into_iter()
        .map(|rooted| match rooted {
            Rooted::Core(store) => Sensor::Core(
                Box::new(SensorSecAgg::new(&*store, threshold as u8).unwrap()),
                store,
            ),
            Rooted::Host(roots) => {
                Sensor::Host(Box::new(SecAggNode::new(roots, threshold).unwrap()))
            }
        })
        .collect()
}

#[test]
fn core_and_host_sensors_establish_roots_and_aggregate_on_them() {
    const N: NodeId = 5;
    const T: usize = 3;
    let f = fixture(N);
    let gateway = MlDsa65Identity::generate();
    // Odd identifiers run the embedded core. Sensor 1 encapsulates to four
    // peers, sensor 5 to none; core and host sit on both ends of pairs.
    let rooted = establish::<8>(&f, N, |id| id % 2 == 1);
    let mut sensors = sensors_from(rooted, T);
    let mut aggregator = Aggregator::new(CLUSTER, GENERATION, 1..=N, T, 2, [0; 32]).unwrap();
    // The masks cancel and every share opens only if all ten roots agree.
    assert!(epoch(
        &mut sensors,
        &mut aggregator,
        &gateway,
        1,
        &BTreeSet::new()
    ));
    // A core sensor and a host sensor drop: their pairwise seeds are
    // recovered through the hints, which also depend on the roots.
    assert!(epoch(
        &mut sensors,
        &mut aggregator,
        &gateway,
        2,
        &BTreeSet::from([3, 4])
    ));
    assert!(epoch(
        &mut sensors,
        &mut aggregator,
        &gateway,
        3,
        &BTreeSet::new()
    ));
}

#[test]
fn a_cluster_of_core_sensors_establishes_and_aggregates() {
    const N: NodeId = 4;
    let f = fixture(N);
    let gateway = MlDsa65Identity::generate();
    let mut sensors = sensors_from(establish::<4>(&f, N, |_| true), 3);
    let mut aggregator = Aggregator::new(CLUSTER, GENERATION, 1..=N, 3, 2, [0; 32]).unwrap();
    assert!(epoch(
        &mut sensors,
        &mut aggregator,
        &gateway,
        1,
        &BTreeSet::new()
    ));
    assert!(epoch(
        &mut sensors,
        &mut aggregator,
        &gateway,
        2,
        &BTreeSet::from([2])
    ));
}

/// A core sensor that has accepted every advertisement of a host cluster,
/// with the bundle of host sensor 1.
struct Midway {
    f: Fixture,
    core: CoreSide<8>,
    host_bundle: MaskKeyBundle,
    adverts: Vec<Vec<u8>>,
}

fn midway() -> Midway {
    let f = fixture(3);
    let mut adverts = Vec::new();
    let mut hosts = Vec::new();
    for id in [1u16, 2] {
        let (setup, advert) = MaskKeySetup::begin(
            id,
            CLUSTER,
            GENERATION,
            &f.host_directory,
            &f.identities[usize::from(id) - 1],
        )
        .unwrap();
        adverts.push(advert.encode().unwrap());
        hosts.push(setup);
    }
    let mut store = KemStore::<8>::new(3);
    let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
    let (machine, _) = SensorMaskKeys::begin(
        &f.directory,
        &mut store,
        &mut Signatures {
            identity: &f.identities[2],
        },
        &mut advert,
    )
    .unwrap();
    adverts.push(advert.to_vec());
    let decoded: Vec<MaskKeyAdvert> = adverts
        .iter()
        .map(|advert| MaskKeyAdvert::decode(advert).unwrap())
        .collect();
    hosts[0]
        .accept_adverts(&decoded, &f.host_directory)
        .unwrap();
    let host_bundle = hosts[0]
        .encapsulate(&f.host_directory, &f.identities[0])
        .unwrap();
    let mut core = CoreSide {
        bundle: vec![0u8; machine.bundle_len()],
        machine,
        store,
        bundle_len: 0,
    };
    for advert in &adverts[..2] {
        core.machine
            .accept_advert(
                advert,
                &f.directory,
                &mut core.store,
                &mut Signatures {
                    identity: &f.identities[2],
                },
                &mut core.bundle,
            )
            .unwrap();
    }
    Midway {
        f,
        core,
        host_bundle,
        adverts,
    }
}

#[test]
fn the_core_rejects_what_a_relay_or_another_sensor_forges() {
    let Midway {
        f,
        mut core,
        host_bundle,
        adverts,
    } = midway();
    let identity = &f.identities[2];
    let delivery = host_bundle
        .deliveries()
        .into_iter()
        .find(|delivery| delivery.recipient == 3)
        .unwrap();
    let mut confirm = [0u8; MASK_KEY_CONFIRM_BYTES];
    let mut accept = |core: &mut CoreSide<8>, delivery: &MaskKeyDelivery| {
        core.machine.accept_delivery(
            &delivery.encode().unwrap(),
            &f.directory,
            &mut core.store,
            &mut Signatures { identity },
            &mut confirm,
        )
    };

    // The relay substitutes a ciphertext it encapsulated itself, with and
    // without repairing the digest list; the ML-DSA signature of sensor 1
    // covers the original digests.
    let key = MaskKeyAdvert::decode(&adverts[2]).unwrap().kem_public_key;
    let (own_ciphertext, _) = ml_kem_512_encapsulate(&key).unwrap();
    let mut substituted = delivery.clone();
    substituted.ciphertext = own_ciphertext.clone();
    assert_eq!(accept(&mut core, &substituted), Err(Error::Authentication));
    for (recipient, digest) in substituted.digests.iter_mut() {
        if *recipient == 3 {
            *digest = hash(&[b"EPICWSN-v1/mask-key-ciphertext", &own_ciphertext]);
        }
    }
    assert_eq!(accept(&mut core, &substituted), Err(Error::Authentication));
    // Sensor 2 presents sensor 1's signed list as its own.
    let mut relabelled = delivery.clone();
    relabelled.sender = 2;
    assert_eq!(accept(&mut core, &relabelled), Err(Error::Authentication));
    // A delivery signed for another generation.
    let mut stale = delivery.clone();
    stale.generation += 1;
    assert_eq!(accept(&mut core, &stale), Err(Error::Roster));
    assert_eq!(
        (core.store.peers(), core.store.staged.peers()),
        (0, 0),
        "no root from a rejected delivery"
    );

    // The genuine delivery is accepted once. Its root is staged.
    assert_eq!(accept(&mut core, &delivery), Ok(()));
    assert_eq!(accept(&mut core, &delivery), Err(Error::Duplicate));
    assert_eq!(core.store.staged.peers(), 0b001);
    // Sensor 2 never delivered: establishment cannot finish, the generation
    // key is still held, and no aggregation round can start on the one
    // root there is. A relay cannot shrink the roster by withholding.
    assert!(!core.machine.is_complete());
    assert_eq!(
        core.machine.finish(&mut core.store),
        Err(Error::InvalidState)
    );
    assert_eq!(core.store.mask_key_erased(), Ok(false));
    assert_eq!(core.store.peers(), 0);
    assert!(SensorSecAgg::<8>::new(&core.store, 2).is_err());
    core.machine.abort(&mut core.store).unwrap();
    assert_eq!(core.store.mask_key_erased(), Ok(true));
    assert_eq!(core.store.staged.peers(), 0);
}

#[test]
fn host_sensors_reject_a_tampered_core_bundle_and_the_core_a_tampered_confirmation() {
    // The core is sensor 1 and encapsulates to host sensors 2 and 3.
    let f = fixture(3);
    let identity = &f.identities[0];
    let mut store = KemStore::<8>::new(1);
    let mut own = [0u8; MASK_KEY_ADVERT_BYTES];
    let (mut machine, own_len) = SensorMaskKeys::<8>::begin(
        &f.directory,
        &mut store,
        &mut Signatures { identity },
        &mut own,
    )
    .unwrap();
    let mut hosts = Vec::new();
    let mut adverts = vec![MaskKeyAdvert::decode(&own[..own_len]).unwrap()];
    for id in [2u16, 3] {
        let (setup, advert) = MaskKeySetup::begin(
            id,
            CLUSTER,
            GENERATION,
            &f.host_directory,
            &f.identities[usize::from(id) - 1],
        )
        .unwrap();
        hosts.push(setup);
        adverts.push(advert);
    }
    let mut bundle = vec![0u8; machine.bundle_len()];
    let mut bundle_len = 0;
    for advert in &adverts[1..] {
        if let AdvertOutcome::Complete { bundle_len: len } = machine
            .accept_advert(
                &advert.encode().unwrap(),
                &f.directory,
                &mut store,
                &mut Signatures { identity },
                &mut bundle,
            )
            .unwrap()
        {
            bundle_len = len;
        }
    }
    for host in &mut hosts {
        host.accept_adverts(&adverts, &f.host_directory).unwrap();
    }
    let core_bundle = MaskKeyBundle::decode(&bundle[..bundle_len]).unwrap();
    let deliveries = core_bundle.deliveries();
    assert_eq!(deliveries.len(), 2);

    // A changed ciphertext, a changed digest list, a changed signature and
    // a delivery cut for the other recipient are all refused by the host.
    let genuine = &deliveries[0];
    let mut swapped = genuine.clone();
    swapped.ciphertext[5] ^= 1;
    let mut relisted = genuine.clone();
    relisted.digests[1].1[0] ^= 1;
    let mut resigned = genuine.clone();
    resigned.signature[9] ^= 1;
    let mut redirected = deliveries[1].clone();
    redirected.recipient = 2;
    for forged in [&swapped, &relisted, &resigned, &redirected] {
        assert!(hosts[0].accept_delivery(forged, &f.host_directory).is_err());
    }
    let confirm = hosts[0]
        .accept_delivery(genuine, &f.host_directory)
        .unwrap();

    // The core refuses a changed tag and a tag from the wrong sensor, and
    // accepts the genuine one once.
    let mut wrong_tag = confirm;
    wrong_tag.tag[0] ^= 1;
    let mut wrong_sender = confirm;
    wrong_sender.sender = 3;
    assert_eq!(
        machine.accept_confirm(&wrong_tag.encode(), &mut store),
        Err(Error::Authentication)
    );
    assert_eq!(
        machine.accept_confirm(&wrong_sender.encode(), &mut store),
        Err(Error::Authentication)
    );
    assert_eq!(
        machine.accept_confirm(&confirm.encode(), &mut store),
        Ok(())
    );
    assert_eq!(
        machine.accept_confirm(&confirm.encode(), &mut store),
        Err(Error::InvalidState)
    );
    // One confirmation is still missing.
    assert_eq!(machine.finish(&mut store), Err(Error::InvalidState));
    assert_eq!(store.peers(), 0);
    let last = hosts[1]
        .accept_delivery(&deliveries[1], &f.host_directory)
        .unwrap();
    machine.accept_confirm(&last.encode(), &mut store).unwrap();
    machine.finish(&mut store).unwrap();
    assert_eq!(store.peers(), 0b110);
    assert_eq!(store.mask_key_erased(), Ok(true));
}

#[test]
fn the_core_rejects_an_advertisement_signed_by_the_wrong_sensor() {
    let f = fixture(3);
    let mut store = KemStore::<8>::new(1);
    let mut advert = [0u8; MASK_KEY_ADVERT_BYTES];
    let identity = &f.identities[0];
    let (mut machine, _) = SensorMaskKeys::begin(
        &f.directory,
        &mut store,
        &mut Signatures { identity },
        &mut advert,
    )
    .unwrap();
    let mut bundle = vec![0u8; machine.bundle_len()];
    // Sensor 3 signs a key and presents it as sensor 2's.
    let (_, genuine) =
        MaskKeySetup::begin(3, CLUSTER, GENERATION, &f.host_directory, &f.identities[2]).unwrap();
    let mut forged = genuine.clone();
    forged.node = 2;
    forged.signature = f.identities[2].sign(&forged.signing_bytes());
    let mut accept = |machine: &mut SensorMaskKeys<8>, advert: &MaskKeyAdvert| {
        machine.accept_advert(
            &advert.encode().unwrap(),
            &f.directory,
            &mut store,
            &mut Signatures { identity },
            &mut bundle,
        )
    };
    assert_eq!(accept(&mut machine, &forged), Err(Error::Authentication));
    // Sensor 3's key signed by an identity that holds no certificate: the
    // directory has only sensor 3's certified key to check against.
    let stranger = MlDsa44Identity::generate();
    let mut unknown = genuine.clone();
    unknown.signature = stranger.sign(&unknown.signing_bytes());
    assert_eq!(accept(&mut machine, &unknown), Err(Error::Authentication));
    // An identifier outside the directory is refused before any signature.
    let mut outsider = genuine.clone();
    outsider.node = 4;
    outsider.signature = f.identities[2].sign(&outsider.signing_bytes());
    assert_eq!(accept(&mut machine, &outsider), Err(Error::Roster));
    assert_eq!(accept(&mut machine, &genuine), Ok(AdvertOutcome::Pending));
}

#[test]
fn establishment_fits_fixed_memory_at_the_normative_profile() {
    // Static memory of key establishment for the sensor that needs most,
    // sensor 1 of 32: the state machine, the bundle with 31 ciphertexts,
    // the largest delivery and one advertisement.
    let machine = std::mem::size_of::<SensorMaskKeys<32>>();
    let bundle = mask_key_bundle_len(31);
    assert_eq!(bundle, 26_300);
    assert_eq!(MASK_KEY_ADVERT_BYTES, 3_229);
    assert_eq!(MAX_MASK_KEY_DELIVERY_BYTES, 5_342);
    assert!(machine < 3_300, "state machine is {machine} bytes");
    // The peer keys themselves are never stored: 31 keys of 800 bytes
    // would be 24,800 bytes more.
    assert!(machine + bundle + MAX_MASK_KEY_DELIVERY_BYTES + MASK_KEY_ADVERT_BYTES < 40 * 1024);
}
