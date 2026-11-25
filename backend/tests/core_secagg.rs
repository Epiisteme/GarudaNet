//! Interoperability of the allocation-free aggregation rounds in
//! `garudanet-core` with the host aggregator and host sensors.
//!
//! The core's round state machine, link layer and driver run against host
//! adapters for the link-key store, the gateway signature check and the
//! entropy source. Every object of an epoch crosses the link in
//! authenticated, fragmented frames in both directions, and the unmodified
//! host gateway consumes what the core emits. The suite shows that
//!
//! * the core's objects are byte for byte those of the host sensor;
//! * clusters of core sensors, and mixed clusters of core and host sensors,
//!   produce exact sums with and without dropouts;
//! * the release rules hold when the gateway misbehaves;
//! * the two link implementations agree under loss, reordering and replay;
//! * the normative 32-sensor profile fits the fixed buffers.
//!
//! It is host evidence of protocol logic, wire formats and buffer sizes. It
//! is not a hardware measurement and it does not run over a radio.

#![cfg(feature = "pqc")]

use std::collections::{BTreeMap, BTreeSet};

use garudanet::{
    NodeId, Seed,
    aggregation::{
        Entropy as HostEntropy, OsEntropy, PairwiseRoots, RosterEcho, SecAggNode, ShareDeal,
        Submission, SurvivorRoster, UnmaskRelease,
    },
    crypto::{AeadKey, hash, open, seal, xof},
    error::Error as HostError,
    join::{DeviceRole, SessionKeys},
    mask_keys::{PeerDirectory, establish_pairwise_roots},
    pqc::{MlDsa44Identity, MlDsa65Identity, MlDsa65Verifier},
    pqc_join::issue_ml_dsa_certificate,
    protocol::{
        Aggregator, Attestation, AttestationSigner, AttestationVerifier, SignedSurvivorRoster,
    },
    rounds::{
        self, Downlink, GatewayRounds, VolatileEpoch, encode_echoes, encode_share_deliveries,
        share_deliveries_len,
    },
    transport::{
        DOWNLINK, FRAME_OVERHEAD_BYTES, MAX_FRAME_BYTES, ObjectKind, ObjectReceiver, ObjectSender,
        UPLINK, fragment_count, framed_len,
    },
};
use garudanet_core::{
    self as core_crate, Entropy as CoreEntropy, HealthTestedTrng, JoinSignatures, KeyHandle,
    LinkKeyHandles, LinkReceiver, LinkSender, ML_DSA_65_PUBLIC_KEY_BYTES, MonotonicStorage,
    ProtectedKeyStore, RadioFrame, RawEntropy, RootTable, RoundEnv, SensorSecAgg, VerifiedRoster,
    max_downlink_object_len, max_uplink_object_len,
};

type CoreError = core_crate::Error;
type CoreResult<T> = core_crate::Result<T>;
type CoreKind = core_crate::ObjectKind;

const CLUSTER: u8 = 1;
const GENERATION: u32 = 1;
const GATEWAY: NodeId = 100;
const UPLINK_KEY: KeyHandle = 1;
const DOWNLINK_KEY: KeyHandle = 2;

/// Host stand-in for the protected key store: Ascon-AEAD128 behind opaque
/// handles.
#[derive(Default)]
struct LinkStore {
    keys: BTreeMap<KeyHandle, AeadKey>,
}

impl LinkStore {
    fn with_keys(keys: &SessionKeys) -> Self {
        Self {
            keys: BTreeMap::from([(UPLINK_KEY, keys.uplink), (DOWNLINK_KEY, keys.downlink)]),
        }
    }
}

impl ProtectedKeyStore for LinkStore {
    fn seal(
        &mut self,
        key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> CoreResult<usize> {
        let key = self.keys.get(&key).ok_or(CoreError::Authentication)?;
        let sealed = seal(key, nonce, aad, plaintext).map_err(|_| CoreError::Authentication)?;
        output
            .get_mut(..sealed.len())
            .ok_or(CoreError::Capacity)?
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
    ) -> CoreResult<usize> {
        let key = self.keys.get(&key).ok_or(CoreError::Authentication)?;
        let opened = open(key, nonce, aad, ciphertext).map_err(|_| CoreError::Authentication)?;
        output
            .get_mut(..opened.len())
            .ok_or(CoreError::Capacity)?
            .copy_from_slice(&opened);
        Ok(opened.len())
    }

    fn erase(&mut self, key: KeyHandle) -> CoreResult<()> {
        self.keys.remove(&key);
        Ok(())
    }

    fn is_erased(&self, key: KeyHandle) -> CoreResult<bool> {
        Ok(!self.keys.contains_key(&key))
    }
}

/// Host stand-in for the device's ML-DSA verification service.
struct GatewaySignatures;

impl JoinSignatures for GatewaySignatures {
    fn verify(&mut self, key: &[u8], message: &[&[u8]], signature: &[u8]) -> CoreResult<()> {
        if key.len() != ML_DSA_65_PUBLIC_KEY_BYTES {
            return Err(CoreError::Authentication);
        }
        let verifier =
            MlDsa65Verifier::from_public_key_bytes(key).map_err(|_| CoreError::Authentication)?;
        if verifier.verify(&message.concat(), signature) {
            Ok(())
        } else {
            Err(CoreError::Authentication)
        }
    }

    fn sign(&mut self, _message: &[&[u8]], _output: &mut [u8]) -> CoreResult<usize> {
        Err(CoreError::InvalidState)
    }
}

/// Deterministic entropy for both crates. The same label yields the same
/// bytes for the same sequence of requests.
struct Stream {
    seed: [u8; 32],
    counter: u64,
}

impl Stream {
    fn new(label: u8) -> Self {
        Self {
            seed: [label; 32],
            counter: 0,
        }
    }

    fn next(&mut self, output: &mut [u8]) {
        xof(&[&self.seed, &self.counter.to_le_bytes()], output);
        self.counter += 1;
    }
}

impl HostEntropy for Stream {
    fn fill(&mut self, output: &mut [u8]) -> garudanet::error::Result<()> {
        self.next(output);
        Ok(())
    }
}

impl CoreEntropy for Stream {
    fn fill(&mut self, output: &mut [u8]) -> CoreResult<()> {
        self.next(output);
        Ok(())
    }
}

impl RawEntropy for Stream {
    fn next_u32(&mut self) -> CoreResult<u32> {
        let mut word = [0u8; 4];
        self.next(&mut word);
        Ok(u32::from_le_bytes(word))
    }
}

/// Host stand-in for the epoch counter that survives a reset.
struct Counter {
    epoch: u32,
}

impl MonotonicStorage for Counter {
    fn epoch(&self) -> CoreResult<u32> {
        Ok(self.epoch)
    }

    fn advance_epoch(&mut self, epoch: u32) -> CoreResult<()> {
        if epoch <= self.epoch {
            return Err(CoreError::Replay);
        }
        self.epoch = epoch;
        Ok(())
    }

    fn firmware_floor(&self) -> CoreResult<u32> {
        Ok(0)
    }

    fn configuration_floor(&self) -> CoreResult<u32> {
        Ok(0)
    }
}

fn test_root(left: NodeId, right: NodeId) -> Seed {
    let (low, high) = if left < right {
        (left, right)
    } else {
        (right, left)
    };
    hash(&[b"interop-root", &low.to_le_bytes(), &high.to_le_bytes()])
}

fn host_roots(count: NodeId, id: NodeId) -> PairwiseRoots {
    let roots = (1..=count)
        .filter(|peer| *peer != id)
        .map(|peer| (peer, test_root(id, peer)))
        .collect();
    PairwiseRoots::new(CLUSTER, GENERATION, id, roots).unwrap()
}

/// Provisions host roots into a core root table, as a device would after
/// mask-key establishment.
fn provision<const M: usize>(roots: &PairwiseRoots) -> RootTable<M> {
    let mut table = RootTable::new(roots.cluster(), roots.generation(), roots.node()).unwrap();
    roots.install_into(&mut table).unwrap();
    table
}

fn session_keys(sensor: NodeId) -> SessionKeys {
    let material = hash(&[b"interop-link", &sensor.to_le_bytes()]);
    SessionKeys {
        uplink: material[..16].try_into().unwrap(),
        downlink: material[16..].try_into().unwrap(),
    }
}

fn host_kind(kind: CoreKind) -> ObjectKind {
    ObjectKind::try_from(kind as u8).unwrap()
}

fn core_kind(kind: ObjectKind) -> CoreKind {
    CoreKind::from_u8(kind as u8).unwrap()
}

/// One sensor built from the embedded core, with its host adapters.
struct CoreSensor<const M: usize, const N: usize> {
    rounds: core_crate::SensorRounds<M, N>,
    store: LinkStore,
    roots: RootTable<M>,
    signatures: GatewaySignatures,
    trng: HealthTestedTrng<Stream>,
    monotonic: Counter,
    gateway_key: Vec<u8>,
    reply: Vec<u8>,
}

impl<const M: usize, const N: usize> CoreSensor<M, N> {
    fn new(
        roots: RootTable<M>,
        threshold: usize,
        last_epoch: u32,
        keys: &SessionKeys,
        gateway_key: &[u8],
    ) -> Box<Self> {
        let secagg = SensorSecAgg::resume(&roots, threshold as u8, last_epoch).unwrap();
        let members = secagg.members().count_ones() as usize;
        let id = secagg.id();
        Box::new(Self {
            rounds: core_crate::SensorRounds::new(
                secagg,
                CLUSTER,
                GATEWAY,
                LinkKeyHandles {
                    uplink: UPLINK_KEY,
                    downlink: DOWNLINK_KEY,
                },
            ),
            store: LinkStore::with_keys(keys),
            roots,
            signatures: GatewaySignatures,
            // The embedded entropy path: a raw source behind the health tests.
            trng: HealthTestedTrng::new(Stream::new(id as u8 ^ 0xa5)),
            monotonic: Counter { epoch: last_epoch },
            gateway_key: gateway_key.to_vec(),
            reply: vec![0; max_uplink_object_len(members)],
        })
    }

    fn on_frame(
        &mut self,
        frame: &[u8],
        reading: &[u32],
    ) -> CoreResult<Option<(CoreKind, Vec<u8>)>> {
        let mut env = RoundEnv {
            store: &mut self.store,
            roots: &mut self.roots,
            signatures: &mut self.signatures,
            entropy: &mut self.trng,
            monotonic: &mut self.monotonic,
            gateway_key: &self.gateway_key,
        };
        let answer = self
            .rounds
            .on_frame(&mut env, frame, reading, &mut self.reply)?;
        Ok(answer.map(|(kind, len)| (kind, self.reply[..len].to_vec())))
    }

    fn seal_fragment(&mut self, kind: CoreKind, object: &[u8], index: usize) -> Vec<u8> {
        let mut frame = RadioFrame::default();
        self.rounds
            .seal_fragment(&mut self.store, kind, object, index, &mut frame)
            .unwrap();
        frame.as_slice().to_vec()
    }

    fn seal(&mut self, kind: CoreKind, object: &[u8]) -> Vec<Vec<u8>> {
        (0..fragment_count(object.len()))
            .map(|index| self.seal_fragment(kind, object, index))
            .collect()
    }
}

#[derive(Debug, PartialEq)]
enum Fault {
    Core(CoreError),
    Host(HostError),
}

enum Sensor<const M: usize, const N: usize> {
    Core(Box<CoreSensor<M, N>>),
    Host(Box<HostSensor>),
}

/// A host sensor with its epoch counter.
struct HostSensor {
    rounds: rounds::SensorRounds,
    epoch: VolatileEpoch,
}

type Answer = (NodeId, ObjectKind, Vec<u8>);

impl<const M: usize, const N: usize> Sensor<M, N> {
    fn on_frame(
        &mut self,
        frame: &[u8],
        reading: &[u32],
        verifier: &MlDsa65Verifier,
    ) -> Result<Option<(ObjectKind, Vec<u8>)>, Fault> {
        match self {
            Self::Core(sensor) => sensor
                .on_frame(frame, reading)
                .map(|answer| answer.map(|(kind, object)| (host_kind(kind), object)))
                .map_err(Fault::Core),
            Self::Host(sensor) => sensor
                .rounds
                .on_frame(frame, reading, &mut OsEntropy, verifier, &mut sensor.epoch)
                .map_err(Fault::Host),
        }
    }

    fn seal(&mut self, kind: ObjectKind, object: &[u8]) -> Vec<Vec<u8>> {
        match self {
            Self::Core(sensor) => sensor.seal(core_kind(kind), object),
            Self::Host(sensor) => sensor.rounds.seal_object(kind, object).unwrap(),
        }
    }

    fn last_epoch(&self) -> u32 {
        match self {
            Self::Core(sensor) => sensor.rounds.secagg().last_epoch(),
            Self::Host(sensor) => sensor.rounds.node().last_epoch(),
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq)]
struct LinkTraffic {
    frames: usize,
    bytes: usize,
}

impl LinkTraffic {
    fn count(&mut self, frames: &[Vec<u8>]) {
        self.frames += frames.len();
        self.bytes += frames.iter().map(Vec::len).sum::<usize>();
    }
}

struct Net<const M: usize, const N: usize> {
    gateway: GatewayRounds,
    gateway_epoch: VolatileEpoch,
    identity: MlDsa65Identity,
    verifier: MlDsa65Verifier,
    sensors: Vec<Sensor<M, N>>,
    readings: Vec<Vec<u32>>,
    up: BTreeMap<NodeId, LinkTraffic>,
    down: BTreeMap<NodeId, LinkTraffic>,
    /// Length of the last object of each kind a sensor sent or received.
    objects: BTreeMap<(NodeId, ObjectKind), usize>,
}

fn reading(sensor: NodeId, dimensions: usize) -> Vec<u32> {
    (0..dimensions as u32)
        .map(|dimension| 1_000 * (dimension + 1) + u32::from(sensor))
        .collect()
}

impl<const M: usize, const N: usize> Net<M, N> {
    /// A cluster with identifiers `1..=count`. `is_core` chooses which
    /// sensors run the embedded core; `roots` supplies each one's roots.
    fn build(
        count: NodeId,
        threshold: usize,
        dimensions: usize,
        is_core: impl Fn(NodeId) -> bool,
        mut roots: impl FnMut(NodeId) -> PairwiseRoots,
    ) -> Self {
        let identity = MlDsa65Identity::generate();
        let gateway_key = identity.public_key_bytes();
        let aggregator = Aggregator::new(
            CLUSTER,
            GENERATION,
            1..=count,
            threshold,
            dimensions,
            [0; 32],
        )
        .unwrap();
        let sensors = (1..=count)
            .map(|id| {
                let roots = roots(id);
                let keys = session_keys(id);
                if is_core(id) {
                    Sensor::Core(CoreSensor::new(
                        provision(&roots),
                        threshold,
                        0,
                        &keys,
                        &gateway_key,
                    ))
                } else {
                    Sensor::Host(Box::new(HostSensor {
                        rounds: rounds::SensorRounds::new(
                            SecAggNode::new(roots, threshold).unwrap(),
                            CLUSTER,
                            GATEWAY,
                            keys,
                        ),
                        epoch: VolatileEpoch::default(),
                    }))
                }
            })
            .collect();
        Self {
            gateway: GatewayRounds::new(
                aggregator,
                GATEWAY,
                (1..=count).map(|id| (id, session_keys(id))),
            ),
            gateway_epoch: VolatileEpoch::default(),
            verifier: identity.verifier(),
            identity,
            sensors,
            readings: (1..=count).map(|id| reading(id, dimensions)).collect(),
            up: BTreeMap::new(),
            down: BTreeMap::new(),
            objects: BTreeMap::new(),
        }
    }

    fn new(
        count: NodeId,
        threshold: usize,
        dimensions: usize,
        is_core: impl Fn(NodeId) -> bool,
    ) -> Self {
        Self::build(count, threshold, dimensions, is_core, |id| {
            host_roots(count, id)
        })
    }

    fn sensor(&mut self, id: NodeId) -> &mut Sensor<M, N> {
        &mut self.sensors[usize::from(id) - 1]
    }

    /// Delivers frames to one sensor and returns its answer, if any.
    fn deliver_to(&mut self, id: NodeId, frames: &[Vec<u8>]) -> Result<Option<Answer>, Fault> {
        self.down.entry(id).or_default().count(frames);
        let index = usize::from(id) - 1;
        let mut answer = None;
        for frame in frames {
            assert!(frame.len() <= MAX_FRAME_BYTES);
            if let Some((kind, object)) =
                self.sensors[index].on_frame(frame, &self.readings[index], &self.verifier)?
            {
                answer = Some((id, kind, object));
            }
        }
        Ok(answer)
    }

    fn deliver(&mut self, down: &Downlink) -> Vec<Answer> {
        let mut answers = Vec::new();
        for (id, frames) in down {
            answers.extend(self.deliver_to(*id, frames).unwrap());
        }
        answers
    }

    /// Carries one answer up to the gateway in frames.
    fn send_up(&mut self, answer: &Answer) -> Result<(), HostError> {
        let (id, kind, object) = answer;
        let frames = self.sensor(*id).seal(*kind, object);
        assert_eq!(frames.len(), fragment_count(object.len()));
        self.up.entry(*id).or_default().count(&frames);
        self.objects.insert((*id, *kind), object.len());
        let mut delivered = None;
        for frame in &frames {
            assert!(frame.len() <= MAX_FRAME_BYTES);
            delivered = self.gateway.on_frame(frame)?.or(delivered);
        }
        assert_eq!(delivered.as_ref(), Some(answer));
        Ok(())
    }

    fn exchange(&mut self, down: &Downlink, silent: &BTreeSet<NodeId>) {
        for answer in self.deliver(down) {
            if !silent.contains(&answer.0) {
                self.send_up(&answer).unwrap();
            }
        }
    }

    /// One epoch. Sensors in `dropped` deal and mask, then fall silent.
    fn epoch(&mut self, epoch: u32, dropped: &BTreeSet<NodeId>) -> Attestation {
        let none = BTreeSet::new();
        let down = self
            .gateway
            .advertise(epoch, &mut self.gateway_epoch)
            .unwrap();
        self.exchange(&down, &none);
        let down = self.gateway.close_dealing().unwrap();
        self.exchange(&down, dropped);
        let down = self.gateway.freeze_roster(&self.identity).unwrap();
        self.exchange(&down, &none);
        let down = self.gateway.relay_echoes().unwrap();
        self.exchange(&down, &none);
        assert!(self.gateway.aggregator().share_faults().is_empty());
        self.gateway.finalize(&self.identity).unwrap().0
    }

    fn expected_sum(&self, dropped: &BTreeSet<NodeId>) -> Vec<u32> {
        let dimensions = self.readings[0].len();
        (0..dimensions)
            .map(|dimension| {
                self.readings
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !dropped.contains(&(*index as NodeId + 1)))
                    .map(|(_, reading)| reading[dimension])
                    .sum()
            })
            .collect()
    }
}

fn roots_among(members: &[NodeId], id: NodeId) -> PairwiseRoots {
    let roots = members
        .iter()
        .filter(|peer| **peer != id)
        .map(|peer| (*peer, test_root(id, *peer)))
        .collect();
    PairwiseRoots::new(CLUSTER, GENERATION, id, roots).unwrap()
}

/// Runs one sensor twice, on the host and in the core, with the same
/// roots, entropy and inputs, and compares every object they produce.
/// `members` has five entries; the last one drops after masking.
fn twin_objects_match(members: [NodeId; 5], twin: NodeId) {
    const T: usize = 3;
    const EPOCH: u32 = 7;
    let dropout = members[4];
    let position = members.iter().position(|id| *id == twin).unwrap();
    assert_ne!(twin, dropout);
    let identity = MlDsa65Identity::generate();
    let gateway_key = identity.public_key_bytes();

    let mut host: Vec<SecAggNode> = members
        .iter()
        .map(|id| SecAggNode::new(roots_among(&members, *id), T).unwrap())
        .collect();
    let mut table: RootTable<64> = provision(&roots_among(&members, twin));
    let mut core = Box::new(SensorSecAgg::<64>::new(&table, T as u8).unwrap());
    assert_eq!(
        core.context(EPOCH).encode(),
        host[position].context(EPOCH).encode()
    );

    // Round 1: the deal.
    let mut deals: BTreeMap<NodeId, ShareDeal> = BTreeMap::new();
    for node in host.iter_mut() {
        let deal = if node.id() == twin {
            node.deal(EPOCH, &mut Stream::new(9)).unwrap()
        } else {
            node.deal(EPOCH, &mut OsEntropy).unwrap()
        };
        deals.insert(node.id(), deal);
    }
    let mut core_deal = vec![0u8; core.deal_len()];
    let len = core
        .deal(EPOCH, &mut table, &mut Stream::new(9), &mut core_deal)
        .unwrap();
    assert_eq!(len, ShareDeal::encoded_len(members.len()));
    assert_eq!(core_deal, deals[&twin].encode().unwrap());
    // The host decodes the core's deal without loss.
    let from_core = ShareDeal::decode(&core_deal).unwrap();
    assert_eq!(from_core, deals[&twin]);

    // Both twins receive the same share deliveries, and the other host
    // sensors can open the shares the core dealt.
    for (dealer, deal) in &deals {
        if *dealer == twin {
            continue;
        }
        let delivery = deal.delivery_for(twin).unwrap();
        host[position].receive_share(&delivery).unwrap();
        core.receive_share(&delivery.encode().unwrap(), &mut table)
            .unwrap();
    }
    for node in host.iter_mut().filter(|node| node.id() != twin) {
        for (dealer, deal) in &deals {
            if *dealer != node.id() && *dealer != twin {
                node.receive_share(&deal.delivery_for(node.id()).unwrap())
                    .unwrap();
            }
        }
        node.receive_share(&from_core.delivery_for(node.id()).unwrap())
            .unwrap();
    }

    // Round 2: the masked input.
    let participants: BTreeSet<NodeId> = members.iter().copied().collect();
    let bitmap = members.iter().fold(0u64, |set, id| set | 1u64 << (id - 1));
    let reading = [100, 200, 300, 400];
    let host_input = host[position].mask(&participants, &reading).unwrap();
    let mut core_input = [0u8; 64];
    let len = core
        .mask(bitmap, &reading, &mut table, &mut core_input)
        .unwrap();
    assert_eq!(&core_input[..len], host_input.encode().unwrap());
    assert_eq!(
        Submission::decode(twin, &core_input[..len]).unwrap(),
        host_input
    );
    for node in host.iter_mut().filter(|node| node.id() != twin) {
        node.mask(&participants, &reading).unwrap();
    }

    // Round 3: the echoes for a roster in which the last member dropped.
    let roster = SurvivorRoster {
        context: host[position].context(EPOCH),
        participants: participants.clone(),
        survivors: members[..4].iter().copied().collect(),
    };
    let mut signed = SignedSurvivorRoster {
        roster: roster.clone(),
        signature: Vec::new(),
    };
    signed.signature = identity.sign(&signed.signing_bytes().unwrap());
    let encoded = signed.encode().unwrap();
    let verified = VerifiedRoster::verify(&encoded, &gateway_key, &mut GatewaySignatures).unwrap();
    assert_eq!(verified.digest(), &roster.digest().unwrap());
    // The same roster under another gateway's key is not a roster.
    let stranger = MlDsa65Identity::generate().public_key_bytes();
    assert_eq!(
        VerifiedRoster::verify(&encoded, &stranger, &mut GatewaySignatures),
        Err(CoreError::Authentication)
    );
    let host_echoes = host[position].echo(&roster).unwrap();
    let mut core_echoes = [0u8; 3 * RosterEcho::ENCODED_BYTES];
    let len = core.echo(&verified, &mut table, &mut core_echoes).unwrap();
    assert_eq!(len, core_echoes.len());
    assert_eq!(core_echoes.as_slice(), encode_echoes(&host_echoes));

    // Round 4: the release, from the echoes the other survivors address
    // to the twin.
    let mut relayed = Vec::new();
    for node in host.iter_mut() {
        if node.id() != twin && roster.survivors.contains(&node.id()) {
            relayed.extend(
                node.echo(&roster)
                    .unwrap()
                    .into_iter()
                    .filter(|echo| echo.recipient == twin),
            );
        }
    }
    let host_release = host[position].release(&roster, &relayed).unwrap();
    let mut core_release = [0u8; 256];
    let len = core
        .release(
            &verified,
            &encode_echoes(&relayed),
            &mut table,
            &mut core_release,
        )
        .unwrap();
    assert_eq!(&core_release[..len], host_release.encode().unwrap());
    let decoded = UnmaskRelease::decode(&core_release[..len]).unwrap();
    assert_eq!(decoded.self_mask_shares.len(), 4);
    assert_eq!(decoded.recovery_shares.len(), 1);
    // The gateway's commitments accept every share the core released.
    for (dealer, share) in &decoded.self_mask_shares {
        let deal = if *dealer == twin {
            &from_core
        } else {
            &deals[dealer]
        };
        deal.verify_released(garudanet::aggregation::SecretKind::SelfMask, share)
            .unwrap();
    }
    deals[&dropout]
        .verify_released(
            garudanet::aggregation::SecretKind::Recovery,
            &decoded.recovery_shares[&dropout],
        )
        .unwrap();
}

#[test]
fn core_objects_are_byte_identical_to_the_host_objects() {
    twin_objects_match([1, 2, 3, 4, 5], 2);
}

#[test]
fn core_objects_match_the_host_at_the_highest_member_identifiers() {
    // Identifiers 63 and 64 sit in the top bits of every bitmap and at the
    // end of every fixed array.
    twin_objects_match([1, 2, 63, 64, 40], 64);
    twin_objects_match([64, 63, 62, 1, 2], 63);
    // A state machine sized for 63 identifiers refuses a roster with 64.
    let table: RootTable<64> = provision(&roots_among(&[1, 2, 64], 1));
    assert_eq!(
        SensorSecAgg::<63>::new(&table, 2).err(),
        Some(CoreError::Capacity)
    );
}

#[test]
fn mixed_cluster_of_core_and_host_sensors_aggregates_over_frames() {
    // Odd identifiers run the embedded core, even ones the host sensor.
    let mut net = Net::<8, { max_downlink_object_len(6) }>::new(6, 4, 2, |id| id % 2 == 1);
    let none = BTreeSet::new();
    let first = net.epoch(1, &none);
    assert_eq!(first.aggregate, net.expected_sum(&none));
    assert_eq!(first.survivor_bitmap, 0b111111);

    // A core sensor and a host sensor deal and mask, then fall silent. The
    // survivors' releases recover their pairwise masks for this epoch only.
    let dropped = BTreeSet::from([3, 6]);
    let second = net.epoch(2, &dropped);
    assert_eq!(second.aggregate, net.expected_sum(&dropped));
    assert_eq!(second.survivor_bitmap, 0b011011);

    // Both return and are masked by seeds the gateway has never seen.
    let third = net.epoch(3, &none);
    assert_eq!(third.aggregate, net.expected_sum(&none));
    for sensor in &net.sensors {
        assert_eq!(sensor.last_epoch(), 3);
    }

    // Core and host sensors put the same number of bytes on the air.
    assert_eq!(net.up[&1], net.up[&2]);
    assert_eq!(net.down[&1], net.down[&2]);
    assert_eq!(
        net.objects[&(1, ObjectKind::ShareDeal)],
        ShareDeal::encoded_len(6)
    );
}

#[test]
fn core_sensors_run_on_roots_from_the_ml_kem_establishment() {
    const N: NodeId = 3;
    let authority = MlDsa65Identity::generate();
    let identities: Vec<MlDsa44Identity> = (0..N).map(|_| MlDsa44Identity::generate()).collect();
    let certificates = (1..=N).map(|id| {
        issue_ml_dsa_certificate(
            id,
            DeviceRole::Sensor,
            0,
            10_000,
            &identities[usize::from(id) - 1],
            &authority,
        )
    });
    let directory =
        PeerDirectory::verified(certificates, 1, &BTreeSet::new(), &authority.verifier()).unwrap();
    let by_id: BTreeMap<NodeId, &MlDsa44Identity> = (1..=N).zip(&identities).collect();
    let (mut established, _) =
        establish_pairwise_roots(CLUSTER, GENERATION, &directory, &by_id).unwrap();

    // Every sensor is a core sensor holding roots that came out of the
    // sensor-to-sensor ML-KEM exchange, not test constants.
    let mut net = Net::<4, { max_downlink_object_len(3) }>::build(
        N,
        2,
        2,
        |_| true,
        |id| established.remove(&id).unwrap(),
    );
    let none = BTreeSet::new();
    assert_eq!(net.epoch(1, &none).aggregate, net.expected_sum(&none));
    let dropped = BTreeSet::from([3]);
    assert_eq!(net.epoch(2, &dropped).aggregate, net.expected_sum(&dropped));
    assert_eq!(net.epoch(3, &none).aggregate, net.expected_sum(&none));
}

#[test]
fn normative_profile_runs_in_the_fixed_buffers() {
    const N: usize = 32;
    const T: usize = 22;
    const DIMENSIONS: usize = 4;
    const DOWN: usize = max_downlink_object_len(N);
    let mut net = Net::<32, DOWN>::new(N as NodeId, T, DIMENSIONS, |_| true);

    // Ten sensors drop: the most the threshold allows.
    let dropped: BTreeSet<NodeId> = (23..=32).collect();
    let first = net.epoch(1, &dropped);
    assert_eq!(first.aggregate, net.expected_sum(&dropped));
    assert_eq!(first.survivor_bitmap, (1u64 << 22) - 1);

    // A full epoch with every sensor present, measured per sensor.
    net.up.clear();
    net.down.clear();
    let none = BTreeSet::new();
    let second = net.epoch(2, &none);
    assert_eq!(second.aggregate, net.expected_sum(&none));

    let deal = ShareDeal::encoded_len(N);
    let input = Submission::encoded_len(DIMENSIONS);
    let echoes = (N - 1) * RosterEcho::ENCODED_BYTES;
    let release = UnmaskRelease::encoded_len(N);
    assert_eq!((deal, input, echoes, release), (5_723, 49, 620, 1_165));
    let up_objects = deal + input + echoes + release;
    let up_frames = [deal, input, echoes, release]
        .map(fragment_count)
        .iter()
        .sum::<usize>();
    assert_eq!(up_frames, 120);
    let deliveries = share_deliveries_len(N);
    let roster = SurvivorRoster::ENCODED_BYTES + 2 + 3_309;
    assert_eq!((deliveries, roster), (4_844, 3_337));
    let down_objects = 10 + deliveries + roster + echoes;
    let down_frames = [10, deliveries, roster, echoes]
        .map(fragment_count)
        .iter()
        .sum::<usize>();
    assert_eq!(down_frames, 140);
    for id in 1..=N as NodeId {
        assert_eq!(
            net.up[&id],
            LinkTraffic {
                frames: up_frames,
                bytes: up_objects + up_frames * FRAME_OVERHEAD_BYTES,
            }
        );
        assert_eq!(
            net.down[&id],
            LinkTraffic {
                frames: down_frames,
                bytes: down_objects + down_frames * FRAME_OVERHEAD_BYTES,
            }
        );
    }
    assert_eq!(net.up[&1].bytes, 11_517);
    assert_eq!(net.down[&1].bytes, 13_431);
    assert_eq!(framed_len(deal), 5_723 + 90 * 33);

    // Static memory of one sensor's aggregation rounds at this profile:
    // the driver with its reassembly buffer, the root table, the reply
    // buffer and one radio frame in each direction.
    let driver = std::mem::size_of::<core_crate::SensorRounds<32, DOWN>>();
    let roots = std::mem::size_of::<RootTable<32>>();
    let reply = max_uplink_object_len(N);
    let frames = 2 * std::mem::size_of::<RadioFrame>();
    let total = driver + roots + reply + frames;
    assert_eq!(DOWN, 4_844);
    assert_eq!(reply, 5_723);
    assert!(driver < 8_400, "driver is {driver} bytes");
    assert!(roots < 1_100, "root table is {roots} bytes");
    assert!(total < 16 * 1024, "rounds need {total} bytes");
}

/// Builds the frames of a downlink object the gateway would not send by
/// itself, under the gateway's real link key and sequence counter.
fn rogue_frames(
    gateway: &mut GatewayRounds,
    sensor: NodeId,
    kind: ObjectKind,
    object: &[u8],
) -> Vec<Vec<u8>> {
    (0..fragment_count(object.len()))
        .map(|index| gateway.seal_fragment(sensor, kind, object, index).unwrap())
        .collect()
}

fn signed_roster(
    identity: &MlDsa65Identity,
    gateway: &GatewayRounds,
    survivors: &[NodeId],
) -> Vec<u8> {
    let mut signed = SignedSurvivorRoster {
        roster: SurvivorRoster {
            context: gateway.aggregator().context(),
            participants: gateway.aggregator().participants().clone(),
            survivors: survivors.iter().copied().collect(),
        },
        signature: Vec::new(),
    };
    signed.signature = identity.sign(&signed.signing_bytes().unwrap());
    signed.encode().unwrap()
}

#[test]
fn an_equivocating_gateway_gets_no_release_for_a_second_roster() {
    let mut net = Net::<8, { max_downlink_object_len(5) }>::new(5, 3, 2, |_| true);
    let none = BTreeSet::new();
    let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.close_dealing().unwrap();
    net.exchange(&down, &none);

    // The gateway signs two rosters for one epoch. Sensors 1 and 4 see one
    // that drops sensor 5; sensors 2, 3 and 5 see one that drops sensor 4.
    let roster_a = signed_roster(&net.identity, &net.gateway, &[1, 2, 3, 4]);
    let roster_b = signed_roster(&net.identity, &net.gateway, &[1, 2, 3, 5]);
    let mut echoes: Vec<RosterEcho> = Vec::new();
    for (sensor, roster) in [
        (1, &roster_a),
        (4, &roster_a),
        (2, &roster_b),
        (3, &roster_b),
        (5, &roster_b),
    ] {
        let frames = rogue_frames(&mut net.gateway, sensor, ObjectKind::SurvivorRoster, roster);
        let (_, kind, object) = net.deliver_to(sensor, &frames).unwrap().unwrap();
        assert_eq!(kind, ObjectKind::RosterEchoes);
        echoes.extend(rounds::decode_echoes(&object).unwrap());
    }

    // Showing sensor 1 the other roster as well achieves nothing: the link
    // delivers one roster per epoch, and the sensor echoed the first.
    let frames = rogue_frames(&mut net.gateway, 1, ObjectKind::SurvivorRoster, &roster_b);
    assert_eq!(net.deliver_to(1, &frames), Ok(None));

    // Every sensor is handed every echo addressed to it.
    let mut releases = BTreeMap::new();
    for sensor in 1..=5 {
        let relay: Vec<RosterEcho> = echoes
            .iter()
            .copied()
            .filter(|echo| echo.recipient == sensor)
            .collect();
        let frames = rogue_frames(
            &mut net.gateway,
            sensor,
            ObjectKind::EchoRelay,
            &encode_echoes(&relay),
        );
        releases.insert(sensor, net.deliver_to(sensor, &frames));
    }
    // Roster A was echoed by two sensors, below the threshold of three:
    // nobody releases for it. Roster B reached a quorum.
    assert_eq!(releases[&1], Err(Fault::Core(CoreError::Threshold)));
    assert_eq!(releases[&4], Err(Fault::Core(CoreError::Threshold)));
    for sensor in [2, 3, 5] {
        let (_, kind, object) = releases[&sensor].as_ref().unwrap().as_ref().unwrap();
        assert_eq!(*kind, ObjectKind::UnmaskRelease);
        let release = UnmaskRelease::decode(object).unwrap();
        // One roster only: sensor 4's recovery share, never its self-mask
        // share, and the reverse for sensor 5.
        assert!(release.recovery_shares.contains_key(&4));
        assert!(!release.self_mask_shares.contains_key(&4));
        assert!(release.self_mask_shares.contains_key(&5));
        assert!(!release.recovery_shares.contains_key(&5));
    }
}

#[test]
fn a_forged_share_delivery_is_skipped_and_the_epoch_still_completes() {
    let mut net = Net::<8, { max_downlink_object_len(5) }>::new(5, 3, 2, |id| id != 4);
    let none = BTreeSet::new();
    let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
    net.exchange(&down, &none);
    let mut down = net.gateway.close_dealing().unwrap();

    // The gateway corrupts the share pair that sensor 2 dealt to sensor 1.
    let participants = net.gateway.aggregator().participants().clone();
    let mut deliveries = net.gateway.aggregator().deliveries_for(1).unwrap();
    let from_two = deliveries
        .iter_mut()
        .find(|delivery| delivery.dealer == 2)
        .unwrap();
    from_two.sealed[5] ^= 1;
    let object = encode_share_deliveries(&participants, &deliveries).unwrap();
    down.insert(
        1,
        rogue_frames(&mut net.gateway, 1, ObjectKind::ShareDeliveries, &object),
    );
    net.exchange(&down, &none);
    let Sensor::Core(sensor) = net.sensor(1) else {
        unreachable!()
    };
    assert_eq!(sensor.rounds.rejected_shares(), 1);
    // The core sensor reported the dealer with its masked input. The
    // complaint is recorded and names nobody: one report about one pair
    // cannot tell the dealer from the holder or, as here, from the relay
    // that corrupted the pair.
    assert_eq!(
        net.gateway.aggregator().deal_complaints(),
        &BTreeMap::from([(2, BTreeSet::from([1]))])
    );
    assert!(net.gateway.aggregator().suspect_dealers().is_empty());
    assert!(net.gateway.aggregator().suspect_holders().is_empty());

    let down = net.gateway.freeze_roster(&net.identity).unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.relay_echoes().unwrap();
    net.exchange(&down, &none);
    // Sensor 1 released a share for every dealer but sensor 2.
    assert_eq!(
        net.objects[&(1, ObjectKind::UnmaskRelease)],
        UnmaskRelease::encoded_len(4)
    );
    assert_eq!(
        net.objects[&(3, ObjectKind::UnmaskRelease)],
        UnmaskRelease::encoded_len(5)
    );
    let attestation = net.gateway.finalize(&net.identity).unwrap().0;
    assert_eq!(attestation.aggregate, net.expected_sum(&none));
}

#[test]
fn a_restarted_core_sensor_refuses_the_epoch_it_already_dealt() {
    let mut net = Net::<8, { max_downlink_object_len(3) }>::new(3, 2, 2, |_| true);
    let advert = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
    let answers = net.deliver(&advert);
    assert_eq!(answers.len(), 3);

    // Sensor 1 resets after dealing. The driver committed the epoch to
    // monotonic storage before it dealt, so the counter survives; the round
    // state and the replay window do not.
    let Sensor::Core(before) = net.sensor(1) else {
        unreachable!()
    };
    let stored = before.monotonic.epoch;
    assert_eq!(stored, 1);
    let gateway_key = net.identity.public_key_bytes();
    *net.sensor(1) = Sensor::Core(CoreSensor::new(
        provision(&host_roots(3, 1)),
        2,
        stored,
        &session_keys(1),
        &gateway_key,
    ));
    // Replaying the advertisement cannot start a second deal for epoch 1
    // under fresh secrets and reused nonces.
    assert_eq!(
        net.deliver_to(1, &advert[&1]),
        Err(Fault::Core(CoreError::Replay))
    );
    let Sensor::Core(sensor) = net.sensor(1) else {
        unreachable!()
    };
    assert_eq!(sensor.rounds.secagg().last_epoch(), 1);
    assert_eq!(sensor.rounds.secagg().round_epoch(), None);

    // The other two sensors finish epoch 1 without it, and it takes part
    // again in epoch 2.
    for answer in &answers[1..] {
        net.send_up(answer).unwrap();
    }
    let none = BTreeSet::new();
    let down = net.gateway.close_dealing().unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.freeze_roster(&net.identity).unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.relay_echoes().unwrap();
    net.exchange(&down, &none);
    let first = net.gateway.finalize(&net.identity).unwrap().0;
    assert_eq!(first.survivor_bitmap, 0b110);
    assert_eq!(first.aggregate, net.expected_sum(&BTreeSet::from([1])));
    assert_eq!(net.epoch(2, &none).aggregate, net.expected_sum(&none));
}

#[test]
fn core_uplink_survives_lost_and_reordered_fragments() {
    let mut net = Net::<8, { max_downlink_object_len(5) }>::new(5, 3, 2, |_| true);
    let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
    let answers = net.deliver(&down);
    for answer in &answers {
        let (id, kind, object) = answer;
        let Sensor::Core(sensor) = net.sensor(*id) else {
            unreachable!()
        };
        let mut frames = sensor.seal(core_kind(*kind), object);
        assert!(frames.len() > 8);
        // Fragments 2 and 5 are lost, the rest arrive in swapped pairs, and
        // one arrives twice.
        let lost = [frames.remove(5), frames.remove(2)];
        for pair in frames.chunks_mut(2) {
            pair.reverse();
        }
        let replayed = frames[0].clone();
        let mut done = None;
        for frame in &frames {
            done = net.gateway.on_frame(frame).unwrap().or(done);
        }
        assert_eq!(net.gateway.on_frame(&replayed), Err(HostError::Replay));
        assert_eq!(done, None);
        // The lost fragments are sealed again under fresh sequence numbers.
        let Sensor::Core(sensor) = net.sensor(*id) else {
            unreachable!()
        };
        let retries = [2, 5].map(|index| sensor.seal_fragment(core_kind(*kind), object, index));
        assert_ne!(retries[0], lost[1]);
        for frame in &retries {
            done = net.gateway.on_frame(frame).unwrap().or(done);
        }
        assert_eq!(done.as_ref(), Some(answer));
    }
    let none = BTreeSet::new();
    let down = net.gateway.close_dealing().unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.freeze_roster(&net.identity).unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.relay_echoes().unwrap();
    net.exchange(&down, &none);
    let attestation = net.gateway.finalize(&net.identity).unwrap().0;
    assert_eq!(attestation.aggregate, net.expected_sum(&none));
}

/// What a receiver did with a frame, comparable across the two crates.
/// The crates name their refusals differently, so every refusal other than
/// a replay is one class.
#[derive(Debug, PartialEq)]
enum Outcome {
    Pending,
    Complete(u8, Vec<u8>),
    Replay,
    Refused,
}

fn host_outcome(result: Result<Option<(ObjectKind, Vec<u8>)>, HostError>) -> Outcome {
    match result {
        Ok(None) => Outcome::Pending,
        Ok(Some((kind, object))) => Outcome::Complete(kind as u8, object),
        Err(HostError::Replay) => Outcome::Replay,
        Err(_) => Outcome::Refused,
    }
}

fn core_outcome<const N: usize>(
    receiver: &LinkReceiver<N>,
    result: CoreResult<Option<CoreKind>>,
) -> Outcome {
    match result {
        Ok(None) => Outcome::Pending,
        Ok(Some(kind)) => Outcome::Complete(kind as u8, receiver.object().unwrap().to_vec()),
        Err(CoreError::Replay) => Outcome::Replay,
        Err(_) => Outcome::Refused,
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

#[test]
fn host_and_core_links_agree_under_loss_reordering_replay_and_tampering() {
    let keys = session_keys(9);
    let mut store = LinkStore::with_keys(&keys);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut completed = 0;
    let mut refused = 0;
    for round in 0..60u32 {
        let epoch = round + 1;
        let len = 1 + rng.below(3_000);
        let mut object = vec![0u8; len];
        xof(&[b"object", &round.to_le_bytes()], &mut object);
        // Even rounds: the host gateway sends down to both receivers. Odd
        // rounds: the core sensor sends up to both receivers.
        let downlink = round % 2 == 0;
        let (direction, source, kind, key, handle) = if downlink {
            (
                DOWNLINK,
                GATEWAY,
                ObjectKind::ShareDeliveries,
                keys.downlink,
                DOWNLINK_KEY,
            )
        } else {
            (UPLINK, 9, ObjectKind::ShareDeal, keys.uplink, UPLINK_KEY)
        };
        let mut host_tx = ObjectSender::new(CLUSTER, source, direction, 0);
        let mut core_tx = LinkSender::new(CLUSTER, source, direction, 0);
        host_tx.start_epoch(epoch).unwrap();
        core_tx.start_epoch(epoch).unwrap();
        let mut seal = |store: &mut LinkStore, index: usize| -> Vec<u8> {
            if downlink {
                host_tx.seal_fragment(&key, kind, &object, index).unwrap()
            } else {
                let mut frame = RadioFrame::default();
                core_tx
                    .seal_fragment(store, handle, core_kind(kind), &object, index, &mut frame)
                    .unwrap();
                frame.as_slice().to_vec()
            }
        };
        let count = fragment_count(len);
        let mut channel: Vec<(usize, Vec<u8>)> = (0..count)
            .map(|index| (index, seal(&mut store, index)))
            .collect();

        // The channel loses a fifth of the frames, swaps neighbours,
        // repeats some frames and corrupts some.
        let mut missing = BTreeSet::new();
        channel.retain(|(index, _)| {
            let keep = rng.below(5) != 0;
            if !keep {
                missing.insert(*index);
            }
            keep
        });
        for at in 1..channel.len() {
            if rng.below(3) == 0 {
                channel.swap(at - 1, at);
            }
        }
        let mut stream: Vec<Vec<u8>> = Vec::new();
        for (_, frame) in &channel {
            if rng.below(8) == 0 {
                let mut corrupted = frame.clone();
                let at = rng.below(corrupted.len());
                corrupted[at] ^= 1 << rng.below(8);
                stream.push(corrupted);
            }
            stream.push(frame.clone());
            if rng.below(8) == 0 {
                stream.push(frame.clone());
            }
        }
        // Then the sender retransmits what was lost, in a random order.
        let mut retries: Vec<usize> = missing.into_iter().collect();
        while !retries.is_empty() {
            let index = retries.swap_remove(rng.below(retries.len()));
            stream.push(seal(&mut store, index));
        }

        let mut host_rx = ObjectReceiver::new(CLUSTER, source, direction, 0, 4_096);
        let mut core_rx = LinkReceiver::<4096>::new(CLUSTER, source, direction, 0);

        // Before anything genuine arrives, every single-bit corruption of
        // one frame is tried on both receivers. Both must refuse it in the
        // same way, and neither may be left in a state that stops the
        // genuine frames below from completing the object.
        // The probed frame is genuine and is never delivered intact.
        let probe = seal(&mut store, rng.below(count));
        for at in 0..probe.len() {
            let mut corrupted = probe.clone();
            corrupted[at] ^= 1 << (at % 8);
            let host = host_outcome(host_rx.accept(&key, &corrupted));
            let accepted = core_rx.accept(&mut store, handle, &corrupted);
            let core = core_outcome(&core_rx, accepted);
            assert_eq!(host, core, "round {round}, byte {at}");
            assert!(
                matches!(host, Outcome::Refused | Outcome::Replay),
                "round {round}, byte {at}"
            );
            refused += 1;
        }
        // Truncated and overlong frames are refused by both as well.
        for frame in [
            &probe[..12],
            &probe[..33],
            &[probe.as_slice(), &[0; 40]].concat(),
        ] {
            assert_eq!(host_outcome(host_rx.accept(&key, frame)), Outcome::Refused);
            assert!(core_rx.accept(&mut store, handle, frame).is_err());
        }

        let mut result = None;
        for frame in &stream {
            let host = host_outcome(host_rx.accept(&key, frame));
            let accepted = core_rx.accept(&mut store, handle, frame);
            let core = core_outcome(&core_rx, accepted);
            assert_eq!(host, core, "round {round}");
            if let Outcome::Complete(kind_byte, bytes) = host {
                assert_eq!(kind_byte, kind as u8);
                assert!(result.replace(bytes).is_none(), "object reported twice");
            }
        }
        assert_eq!(result.as_deref(), Some(object.as_slice()), "round {round}");
        completed += 1;
    }
    assert_eq!(completed, 60);
    assert!(refused > 60 * 34);
}

impl<const M: usize, const N: usize> CoreSensor<M, N> {
    /// Installs fresh link keys under new handles, as a rekey would.
    fn rekey(&mut self, keys: &SessionKeys) {
        let handles = LinkKeyHandles {
            uplink: UPLINK_KEY + 2,
            downlink: DOWNLINK_KEY + 2,
        };
        self.store.keys.insert(handles.uplink, keys.uplink);
        self.store.keys.insert(handles.downlink, keys.downlink);
        self.store.erase(UPLINK_KEY).unwrap();
        self.store.erase(DOWNLINK_KEY).unwrap();
        self.rounds.set_link_keys(handles);
    }
}

#[test]
fn core_links_keep_working_after_a_rekey() {
    let mut net = Net::<8, { max_downlink_object_len(4) }>::new(4, 3, 2, |id| id != 4);
    let none = BTreeSet::new();
    assert_eq!(net.epoch(1, &none).aggregate, net.expected_sum(&none));

    // Core sensor 2 and the gateway switch to fresh link keys.
    let fresh = SessionKeys {
        uplink: [0x71; 16],
        downlink: [0x82; 16],
    };
    let Sensor::Core(sensor) = net.sensor(2) else {
        unreachable!()
    };
    sensor.rekey(&fresh);
    // Until the gateway follows, the sensor does not hear it.
    let stale = net
        .gateway
        .seal_fragment(2, ObjectKind::EchoRelay, &[0; 20], 0)
        .unwrap();
    assert_eq!(
        net.deliver_to(2, &[stale]),
        Err(Fault::Core(CoreError::Authentication))
    );
    net.gateway.set_link_keys(2, fresh).unwrap();
    assert_eq!(net.epoch(2, &none).aggregate, net.expected_sum(&none));
    let dropped = BTreeSet::from([2]);
    assert_eq!(net.epoch(3, &dropped).aggregate, net.expected_sum(&dropped));

    // A gateway that falls back to the old keys is refused by the sensor.
    net.gateway.set_link_keys(2, session_keys(2)).unwrap();
    let down = net.gateway.advertise(4, &mut net.gateway_epoch).unwrap();
    assert_eq!(
        net.deliver_to(2, &down[&2]),
        Err(Fault::Core(CoreError::Authentication))
    );
}

#[test]
fn a_roster_signed_by_another_key_gets_no_echo_from_a_core_sensor() {
    let mut net = Net::<8, { max_downlink_object_len(3) }>::new(3, 2, 2, |_| true);
    let none = BTreeSet::new();
    let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
    net.exchange(&down, &none);
    let down = net.gateway.close_dealing().unwrap();
    net.exchange(&down, &none);

    // Whoever holds the link key but not the gateway's signing key cannot
    // make a sensor echo: the roster is well formed and correctly framed,
    // and signed by a different ML-DSA-65 key.
    let stranger = MlDsa65Identity::generate();
    let roster = signed_roster(&stranger, &net.gateway, &[1, 2, 3]);
    let frames = rogue_frames(&mut net.gateway, 1, ObjectKind::SurvivorRoster, &roster);
    assert_eq!(
        net.deliver_to(1, &frames),
        Err(Fault::Core(CoreError::Authentication))
    );
    // The genuine roster still works for the other sensors.
    let genuine = signed_roster(&net.identity, &net.gateway, &[1, 2, 3]);
    for sensor in [2, 3] {
        let frames = rogue_frames(
            &mut net.gateway,
            sensor,
            ObjectKind::SurvivorRoster,
            &genuine,
        );
        let (_, kind, _) = net.deliver_to(sensor, &frames).unwrap().unwrap();
        assert_eq!(kind, ObjectKind::RosterEchoes);
    }
}

#[test]
fn both_links_call_a_stale_frame_with_an_unknown_message_type_a_replay() {
    // Found by review: the receivers used to disagree on these frames.
    let keys = session_keys(9);
    let mut store = LinkStore::with_keys(&keys);
    for (direction, source, key, handle, head) in [
        (UPLINK, 9, keys.uplink, UPLINK_KEY, [0x10u8, 1, 9, 0]),
        (
            DOWNLINK,
            GATEWAY,
            keys.downlink,
            DOWNLINK_KEY,
            [0x1f, 1, 100, 0],
        ),
    ] {
        let mut frame = vec![0u8; 34];
        frame[..4].copy_from_slice(&head);
        let mut host = ObjectReceiver::new(CLUSTER, source, direction, 0, 512);
        let mut core = LinkReceiver::<512>::new(CLUSTER, source, direction, 0);
        assert_eq!(host.accept(&key, &frame), Err(HostError::Replay));
        assert_eq!(
            core.accept(&mut store, handle, &frame),
            Err(CoreError::Replay)
        );
        // Above the floor both get as far as the tag and refuse there.
        frame[4] = 1;
        assert_eq!(host_outcome(host.accept(&key, &frame)), Outcome::Refused);
        let accepted = core.accept(&mut store, handle, &frame);
        assert_eq!(core_outcome(&core, accepted), Outcome::Refused);
    }
}
