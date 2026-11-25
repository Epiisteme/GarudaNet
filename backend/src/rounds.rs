//! Aggregation epochs over the authenticated, fragmented link.
//!
//! [`GatewayRounds`] wraps the aggregator state machine and one link per
//! sensor; [`SensorRounds`] wraps a sensor's round state machine and its
//! link with the gateway. Between them every object of an epoch travels in
//! frames (`transport`):
//!
//! | Round | Down (gateway to sensor)        | Up (sensor to gateway) |
//! | ----- | ------------------------------- | ---------------------- |
//! | 1     | epoch advertisement             | share deal             |
//! | 2     | participants, share deliveries  | masked input           |
//! | 3     | signed survivor roster          | roster echoes          |
//! | 4     | relayed echoes                  | share release          |
//!
//! Framing adds one check the objects alone do not carry: the gateway
//! accepts a deal, an echo set or a release only if the object names the
//! sensor whose link key authenticated the frames. A sensor cannot submit
//! an object in another sensor's name.
//!
//! The allocation-free sensor driver is `garudanet_core::SensorRounds`.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Epoch, NodeId,
    accumulator::EpochAccumulator,
    aggregation::{
        Entropy, EpochContext, RosterEcho, SecAggNode, ShareDeal, ShareDelivery, Submission,
        SurvivorRoster, UnmaskRelease, member_bitmap,
    },
    error::{Error, Result},
    frame::Header,
    join::{Cursor, SessionKeys},
    persistence::SecureHardware,
    protocol::{
        Aggregator, Attestation, AttestationSigner, AttestationVerifier, SignedSurvivorRoster,
    },
    transport::{DOWNLINK, ObjectKind, ObjectReceiver, ObjectSender, UPLINK},
};

/// Frames for each sensor, in the order they are to be sent.
pub type Downlink = BTreeMap<NodeId, Vec<Vec<u8>>>;

/// The epoch counter that survives a restart. A party commits an epoch
/// here before it draws a secret or seals a frame for it, and never works
/// in an epoch at or below the stored one. This is what keeps one-time
/// masks and AEAD nonces from being used twice across a restart. A
/// deployment backs it with a hardware monotonic counter
/// ([`HardwareEpoch`]); the sensor core uses `MonotonicStorage`.
pub trait EpochStore {
    fn epoch(&self) -> Result<Epoch>;
    /// Stores `epoch`, which must be above the stored value.
    fn advance_epoch(&mut self, epoch: Epoch) -> Result<()>;
}

/// An [`EpochStore`] over the secure hardware's monotonic epoch counter.
pub struct HardwareEpoch<'a, H: SecureHardware>(pub &'a mut H);

impl<H: SecureHardware> EpochStore for HardwareEpoch<'_, H> {
    fn epoch(&self) -> Result<Epoch> {
        self.0.monotonic_epoch()
    }

    fn advance_epoch(&mut self, epoch: Epoch) -> Result<()> {
        if epoch <= self.0.monotonic_epoch()? {
            return Err(Error::Replay);
        }
        self.0.advance_monotonic_epoch(epoch)
    }
}

/// An [`EpochStore`] in process memory, for tests and demonstrations. It
/// does not survive a restart and gives no protection across one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VolatileEpoch(pub Epoch);

impl EpochStore for VolatileEpoch {
    fn epoch(&self) -> Result<Epoch> {
        Ok(self.0)
    }

    fn advance_epoch(&mut self, epoch: Epoch) -> Result<()> {
        if epoch <= self.0 {
            return Err(Error::Replay);
        }
        self.0 = epoch;
        Ok(())
    }
}

/// Refuses `epoch` unless it is above the stored one, then stores it.
fn commit_epoch(store: &mut impl EpochStore, epoch: Epoch) -> Result<()> {
    if epoch <= store.epoch()? {
        return Err(Error::Replay);
    }
    store.advance_epoch(epoch)
}

/// Largest object a sensor sends: its share deal for 64 members.
const MAX_UPLINK_OBJECT_BYTES: usize = 11_483;
/// Largest object a gateway sends: share deliveries for 64 members.
const MAX_DOWNLINK_OBJECT_BYTES: usize = 8 + 63 * ShareDelivery::ENCODED_BYTES;

/// Encoded length of the share-delivery object a sensor receives in a
/// round with `participants` participants.
pub fn share_deliveries_len(participants: usize) -> usize {
    8 + participants.saturating_sub(1) * ShareDelivery::ENCODED_BYTES
}

/// Participant bitmap followed by the deliveries addressed to one holder.
pub fn encode_share_deliveries(
    participants: &BTreeSet<NodeId>,
    deliveries: &[ShareDelivery],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(share_deliveries_len(deliveries.len() + 1));
    out.extend_from_slice(&member_bitmap(participants)?.to_le_bytes());
    for delivery in deliveries {
        out.extend_from_slice(&delivery.encode()?);
    }
    Ok(out)
}

pub fn decode_share_deliveries(input: &[u8]) -> Result<(BTreeSet<NodeId>, Vec<ShareDelivery>)> {
    let mut cursor = Cursor::new(input);
    let bitmap = cursor.u64()?;
    let participants = (1..=64u16)
        .filter(|node| bitmap & (1u64 << (node - 1)) != 0)
        .collect();
    let rest = input.len() - 8;
    if rest % ShareDelivery::ENCODED_BYTES != 0 {
        return Err(Error::InvalidFrame);
    }
    let mut deliveries = Vec::with_capacity(rest / ShareDelivery::ENCODED_BYTES);
    for _ in 0..rest / ShareDelivery::ENCODED_BYTES {
        deliveries.push(ShareDelivery::decode(
            cursor.take(ShareDelivery::ENCODED_BYTES)?,
        )?);
    }
    cursor.finish()?;
    Ok((participants, deliveries))
}

/// Splits a masked-input object into the masked input and the dealers the
/// sender complains about. The complaint bitmap is the last eight bytes and
/// is present only when it is not empty.
pub fn split_masked_input(object: &[u8]) -> Result<(&[u8], BTreeSet<NodeId>)> {
    let dimensions = usize::from(*object.first().ok_or(Error::InvalidFrame)?);
    let input_len = Submission::encoded_len(dimensions);
    match object.len().checked_sub(input_len) {
        Some(0) => Ok((object, BTreeSet::new())),
        Some(8) => {
            let (input, bitmap) = object.split_at(input_len);
            let bitmap = u64::from_le_bytes(bitmap.try_into().map_err(|_| Error::InvalidFrame)?);
            if bitmap == 0 {
                // An empty complaint must be omitted: one encoding per meaning.
                return Err(Error::InvalidFrame);
            }
            Ok((
                input,
                (1..=64u16)
                    .filter(|node| bitmap & (1u64 << (node - 1)) != 0)
                    .collect(),
            ))
        }
        _ => Err(Error::InvalidFrame),
    }
}

pub fn encode_echoes(echoes: &[RosterEcho]) -> Vec<u8> {
    echoes.iter().flat_map(RosterEcho::encode).collect()
}

pub fn decode_echoes(input: &[u8]) -> Result<Vec<RosterEcho>> {
    if input.len() % RosterEcho::ENCODED_BYTES != 0 {
        return Err(Error::InvalidFrame);
    }
    input
        .chunks_exact(RosterEcho::ENCODED_BYTES)
        .map(RosterEcho::decode)
        .collect()
}

struct GatewayLink {
    keys: SessionKeys,
    receiver: ObjectReceiver,
    sender: ObjectSender,
}

/// Gateway side of the framed rounds: the aggregator and one link per
/// sensor. The gateway is not trusted for privacy; everything it handles
/// here is public to it by design.
pub struct GatewayRounds {
    aggregator: Aggregator,
    cluster: u8,
    links: BTreeMap<NodeId, GatewayLink>,
}

impl GatewayRounds {
    /// `gateway` is the identifier this gateway puts in its frame headers.
    /// `links` holds the session keys of every joined sensor. After a
    /// restart, build `aggregator` with [`Aggregator::resume`] from the
    /// stored epoch: the links take their floor from it, so no frame of
    /// that epoch or an earlier one is sent or accepted again.
    pub fn new(
        aggregator: Aggregator,
        gateway: NodeId,
        links: impl IntoIterator<Item = (NodeId, SessionKeys)>,
    ) -> Self {
        let context = aggregator.context();
        let links = links
            .into_iter()
            .map(|(sensor, keys)| {
                (
                    sensor,
                    GatewayLink {
                        keys,
                        receiver: ObjectReceiver::new(
                            context.cluster,
                            sensor,
                            UPLINK,
                            context.epoch,
                            MAX_UPLINK_OBJECT_BYTES,
                        ),
                        sender: ObjectSender::new(
                            context.cluster,
                            gateway,
                            DOWNLINK,
                            context.epoch,
                        ),
                    },
                )
            })
            .collect();
        Self {
            aggregator,
            cluster: context.cluster,
            links,
        }
    }

    pub fn aggregator(&self) -> &Aggregator {
        &self.aggregator
    }

    /// Direct access for fault injection and audits.
    pub fn aggregator_mut(&mut self) -> &mut Aggregator {
        &mut self.aggregator
    }

    /// Installs the link keys of a completed rekey.
    pub fn set_link_keys(&mut self, sensor: NodeId, keys: SessionKeys) -> Result<()> {
        self.links
            .get_mut(&sensor)
            .ok_or(Error::RosterMismatch)?
            .keys = keys;
        Ok(())
    }

    fn send(&mut self, sensor: NodeId, kind: ObjectKind, object: &[u8]) -> Result<Vec<Vec<u8>>> {
        let link = self.links.get_mut(&sensor).ok_or(Error::RosterMismatch)?;
        link.sender.seal_object(&link.keys.downlink, kind, object)
    }

    /// Seals one fragment of a downlink object again, under a fresh
    /// sequence number, to retransmit a fragment a sensor did not receive.
    pub fn seal_fragment(
        &mut self,
        sensor: NodeId,
        kind: ObjectKind,
        object: &[u8],
        index: usize,
    ) -> Result<Vec<u8>> {
        let link = self.links.get_mut(&sensor).ok_or(Error::RosterMismatch)?;
        link.sender
            .seal_fragment(&link.keys.downlink, kind, object, index)
    }

    /// Round 1, down. Opens the epoch and advertises it to every sensor.
    /// The epoch is committed to `store` before any frame is sealed for it.
    pub fn advertise(&mut self, epoch: Epoch, store: &mut impl EpochStore) -> Result<Downlink> {
        if epoch <= self.aggregator.context().epoch {
            return Err(Error::Replay);
        }
        commit_epoch(store, epoch)?;
        let context = self.aggregator.advertise(epoch)?.encode();
        let sensors: Vec<NodeId> = self.links.keys().copied().collect();
        let mut out = Downlink::new();
        for sensor in sensors {
            self.links
                .get_mut(&sensor)
                .ok_or(Error::RosterMismatch)?
                .sender
                .start_epoch(epoch)?;
            out.insert(
                sensor,
                self.send(sensor, ObjectKind::EpochAdvert, &context)?,
            );
        }
        Ok(out)
    }

    /// Processes one uplink frame. The sensor is taken from the frame
    /// header and is authenticated by that sensor's uplink key. When the
    /// frame completes an object it is handed to the aggregator, and its
    /// kind and bytes are returned.
    pub fn on_frame(&mut self, frame: &[u8]) -> Result<Option<(NodeId, ObjectKind, Vec<u8>)>> {
        let header = Header::decode(frame)?;
        if header.cluster != self.cluster {
            return Err(Error::Authentication);
        }
        if header.epoch != self.aggregator.context().epoch {
            return Err(Error::Replay);
        }
        let sensor = header.source;
        let link = self.links.get_mut(&sensor).ok_or(Error::Authentication)?;
        let Some((kind, object)) = link.receiver.accept(&link.keys.uplink, frame)? else {
            return Ok(None);
        };
        match kind {
            ObjectKind::ShareDeal => {
                let deal = ShareDeal::decode(&object)?;
                if deal.dealer != sensor {
                    return Err(Error::RosterMismatch);
                }
                self.aggregator.accept_deal(deal)?;
            }
            ObjectKind::MaskedInput => {
                let (input, complaints) = split_masked_input(&object)?;
                let submission = Submission::decode(sensor, input)?;
                if complaints.is_empty() {
                    self.aggregator.submit(submission)?;
                } else {
                    // The input and its complaint stand or fall together.
                    self.aggregator
                        .submit_with_complaints(submission, &complaints)?;
                }
            }
            ObjectKind::RosterEchoes => {
                self.aggregator
                    .relay_echoes(sensor, &decode_echoes(&object)?)?;
            }
            ObjectKind::UnmaskRelease => {
                let release = UnmaskRelease::decode(&object)?;
                if release.holder != sensor {
                    return Err(Error::RosterMismatch);
                }
                self.aggregator.accept_release(release)?;
            }
            // The receiver only delivers uplink kinds.
            _ => return Err(Error::InvalidFrame),
        }
        Ok(Some((sensor, kind, object)))
    }

    /// Round 2, down. Fixes the participant set and sends every participant
    /// the set and the share pairs addressed to it.
    pub fn close_dealing(&mut self) -> Result<Downlink> {
        let participants = self.aggregator.close_dealing()?;
        let mut out = Downlink::new();
        for holder in &participants {
            let object =
                encode_share_deliveries(&participants, &self.aggregator.deliveries_for(*holder)?)?;
            out.insert(
                *holder,
                self.send(*holder, ObjectKind::ShareDeliveries, &object)?,
            );
        }
        Ok(out)
    }

    /// Round 3, down. Fixes and signs the survivor roster and sends it to
    /// every survivor.
    pub fn freeze_roster(&mut self, signer: &impl AttestationSigner) -> Result<Downlink> {
        let signed = self.aggregator.freeze_roster(signer)?.clone();
        let object = signed.encode()?;
        let mut out = Downlink::new();
        for survivor in &signed.roster.survivors {
            out.insert(
                *survivor,
                self.send(*survivor, ObjectKind::SurvivorRoster, &object)?,
            );
        }
        Ok(out)
    }

    /// Round 4, down. Relays to every survivor the echoes addressed to it.
    /// The gateway can neither verify nor forge them.
    pub fn relay_echoes(&mut self) -> Result<Downlink> {
        let survivors = self
            .aggregator
            .signed_roster()
            .ok_or(Error::InvalidState)?
            .roster
            .survivors
            .clone();
        let mut out = Downlink::new();
        for survivor in &survivors {
            let echoes = self.aggregator.echoes_for(*survivor);
            if echoes.is_empty() {
                continue;
            }
            out.insert(
                *survivor,
                self.send(*survivor, ObjectKind::EchoRelay, &encode_echoes(&echoes))?,
            );
        }
        Ok(out)
    }

    /// Reconstructs the epoch secrets from verified releases, removes the
    /// masks and signs the aggregate.
    pub fn finalize(
        &mut self,
        signer: &impl AttestationSigner,
    ) -> Result<(Attestation, EpochAccumulator)> {
        self.aggregator.finalize(signer)
    }
}

/// Host sensor side of the framed rounds. It mirrors
/// `garudanet_core::SensorRounds` with heap objects.
pub struct SensorRounds {
    node: SecAggNode,
    keys: SessionKeys,
    receiver: ObjectReceiver,
    sender: ObjectSender,
    roster: Option<SurvivorRoster>,
    rejected_shares: usize,
}

impl SensorRounds {
    /// `gateway` is the identifier the gateway puts in its frame headers,
    /// and `keys` are the link keys admitted by the join. After a restart,
    /// build `node` with [`SecAggNode::resume`] from the stored epoch.
    pub fn new(node: SecAggNode, cluster: u8, gateway: NodeId, keys: SessionKeys) -> Self {
        let floor = node.last_epoch();
        Self {
            receiver: ObjectReceiver::new(
                cluster,
                gateway,
                DOWNLINK,
                floor,
                MAX_DOWNLINK_OBJECT_BYTES,
            ),
            sender: ObjectSender::new(cluster, node.id(), UPLINK, floor),
            node,
            keys,
            roster: None,
            rejected_shares: 0,
        }
    }

    pub fn node(&self) -> &SecAggNode {
        &self.node
    }

    /// Share deliveries of the current epoch that failed to open or to
    /// match the dealer's commitments. They are skipped, not fatal.
    pub fn rejected_shares(&self) -> usize {
        self.rejected_shares
    }

    /// Installs the link keys of a completed rekey.
    pub fn set_link_keys(&mut self, keys: SessionKeys) {
        self.keys = keys;
    }

    /// Processes one downlink frame. If it completes an object, runs the
    /// round step and returns the sensor's answer. `reading` is used only
    /// when the frame completes the share deliveries. `gateway` verifies
    /// the roster signature under the key accepted at the join. A new
    /// epoch is committed to `store` before the sensor deals for it.
    pub fn on_frame(
        &mut self,
        frame: &[u8],
        reading: &[u32],
        rng: &mut impl Entropy,
        gateway: &impl AttestationVerifier,
        store: &mut impl EpochStore,
    ) -> Result<Option<(ObjectKind, Vec<u8>)>> {
        let Some((kind, object)) = self.receiver.accept(&self.keys.downlink, frame)? else {
            return Ok(None);
        };
        let epoch = self.receiver.epoch();
        // Every object after the advertisement belongs to the epoch this
        // sensor dealt in. A sensor that missed an advertisement takes no
        // part in that epoch.
        if kind != ObjectKind::EpochAdvert && self.node.round_epoch() != Some(epoch) {
            // The link has moved past the round still held here: its
            // secrets have no further use and are erased.
            self.abort_round();
            return Err(Error::InvalidState);
        }
        match kind {
            ObjectKind::EpochAdvert => {
                let context = EpochContext::decode(&object)?;
                if context.epoch != epoch {
                    return Err(Error::InvalidFrame);
                }
                // Cluster, mask-key generation and threshold are this
                // sensor's configuration, not the gateway's to choose.
                if context != self.node.context(epoch) {
                    return Err(Error::InvalidConfig("advertised context differs"));
                }
                commit_epoch(store, epoch)?;
                self.roster = None;
                self.rejected_shares = 0;
                self.sender.start_epoch(epoch)?;
                let deal = self.node.deal(epoch, rng)?;
                Ok(Some((ObjectKind::ShareDeal, deal.encode()?)))
            }
            ObjectKind::ShareDeliveries => {
                let (participants, deliveries) = decode_share_deliveries(&object)?;
                for delivery in &deliveries {
                    if self.node.receive_share(delivery).is_err() {
                        self.rejected_shares += 1;
                    }
                }
                let submission = self.node.mask(&participants, reading)?;
                // Participants whose share pair this sensor does not hold
                // are reported with the masked input.
                let complaints: BTreeSet<NodeId> = participants
                    .difference(&self.node.held_dealers())
                    .copied()
                    .collect();
                let mut object = submission.encode()?;
                if !complaints.is_empty() {
                    object.extend_from_slice(&member_bitmap(&complaints)?.to_le_bytes());
                }
                Ok(Some((ObjectKind::MaskedInput, object)))
            }
            ObjectKind::SurvivorRoster => {
                let signed = SignedSurvivorRoster::decode(&object)?;
                signed.verify(gateway)?;
                let echoes = self.node.echo(&signed.roster)?;
                self.roster = Some(signed.roster);
                Ok(Some((ObjectKind::RosterEchoes, encode_echoes(&echoes))))
            }
            ObjectKind::EchoRelay => {
                let roster = self.roster.as_ref().ok_or(Error::InvalidState)?;
                let release = self.node.release(roster, &decode_echoes(&object)?)?;
                Ok(Some((ObjectKind::UnmaskRelease, release.encode()?)))
            }
            // The receiver only delivers downlink kinds.
            _ => Err(Error::InvalidFrame),
        }
    }

    /// Seals every fragment of an uplink object, in order.
    pub fn seal_object(&mut self, kind: ObjectKind, object: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.sender.seal_object(&self.keys.uplink, kind, object)
    }

    /// Seals one fragment again, under a fresh sequence number.
    pub fn seal_fragment(
        &mut self,
        kind: ObjectKind,
        object: &[u8],
        index: usize,
    ) -> Result<Vec<u8>> {
        self.sender
            .seal_fragment(&self.keys.uplink, kind, object, index)
    }

    /// Abandons the current epoch and erases its secrets.
    pub fn abort_round(&mut self) {
        self.node.abort_round();
        self.roster = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::test_support::{TestEntropy, test_nodes};
    use crate::transport::{FRAME_OVERHEAD_BYTES, MAX_FRAME_BYTES, fragment_count};

    const GATEWAY: NodeId = 100;

    struct Signer;
    impl AttestationSigner for Signer {
        fn sign(&self, message: &[u8]) -> Vec<u8> {
            crate::crypto::hash(&[b"test-signature", message]).to_vec()
        }
    }
    impl AttestationVerifier for Signer {
        fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            self.sign(message) == signature
        }
    }

    struct Net {
        gateway: GatewayRounds,
        gateway_epoch: VolatileEpoch,
        sensors: Vec<SensorRounds>,
        sensor_epochs: Vec<VolatileEpoch>,
        rng: TestEntropy,
        /// Bytes on the air, uplink and downlink, and frame counts.
        up_bytes: usize,
        down_bytes: usize,
        frames: usize,
    }

    fn keys(sensor: NodeId) -> SessionKeys {
        SessionKeys {
            uplink: [sensor as u8; 16],
            downlink: [sensor as u8 ^ 0xff; 16],
        }
    }

    fn net(count: NodeId, threshold: usize) -> Net {
        let aggregator = Aggregator::new(1, 1, 1..=count, threshold, 2, [0; 32]).unwrap();
        Net {
            gateway: GatewayRounds::new(
                aggregator,
                GATEWAY,
                (1..=count).map(|sensor| (sensor, keys(sensor))),
            ),
            sensors: test_nodes(count, threshold, 1)
                .into_iter()
                .map(|node| {
                    let sensor = node.id();
                    SensorRounds::new(node, 1, GATEWAY, keys(sensor))
                })
                .collect(),
            gateway_epoch: VolatileEpoch::default(),
            sensor_epochs: vec![VolatileEpoch::default(); usize::from(count)],
            rng: TestEntropy::new(3),
            up_bytes: 0,
            down_bytes: 0,
            frames: 0,
        }
    }

    impl Net {
        /// Delivers downlink frames and carries every answer back up,
        /// except the answers of sensors in `silent`.
        fn exchange(&mut self, down: Downlink, silent: &[NodeId]) -> Result<()> {
            for (sensor, frames) in down {
                let index = usize::from(sensor) - 1;
                let reading = [u32::from(sensor) * 10, u32::from(sensor)];
                let mut answer = None;
                for frame in &frames {
                    assert!(frame.len() <= MAX_FRAME_BYTES);
                    self.down_bytes += frame.len();
                    self.frames += 1;
                    if let Some(reply) = self.sensors[index].on_frame(
                        frame,
                        &reading,
                        &mut self.rng,
                        &Signer,
                        &mut self.sensor_epochs[index],
                    )? {
                        answer = Some(reply);
                    }
                }
                let Some((kind, object)) = answer else {
                    continue;
                };
                if silent.contains(&sensor) {
                    continue;
                }
                let frames = self.sensors[index].seal_object(kind, &object)?;
                assert_eq!(frames.len(), fragment_count(object.len()));
                let mut delivered = None;
                for frame in &frames {
                    self.up_bytes += frame.len();
                    self.frames += 1;
                    delivered = self.gateway.on_frame(frame)?.or(delivered);
                }
                assert_eq!(delivered, Some((sensor, kind, object)));
            }
            Ok(())
        }

        fn epoch(&mut self, epoch: Epoch, dropped: &[NodeId]) -> Result<Attestation> {
            let down = self.gateway.advertise(epoch, &mut self.gateway_epoch)?;
            self.exchange(down, &[])?;
            let down = self.gateway.close_dealing()?;
            self.exchange(down, dropped)?;
            let down = self.gateway.freeze_roster(&Signer)?;
            self.exchange(down, &[])?;
            let down = self.gateway.relay_echoes()?;
            self.exchange(down, &[])?;
            Ok(self.gateway.finalize(&Signer)?.0)
        }
    }

    #[test]
    fn every_round_object_travels_in_frames_and_the_sum_is_exact() {
        let mut net = net(5, 3);
        let attestation = net.epoch(1, &[]).unwrap();
        assert_eq!(attestation.aggregate, vec![150, 15]);
        assert_eq!(attestation.survivor_bitmap, 0b11111);

        // Bytes on the air are the object bytes plus 33 per frame.
        let n = 5;
        let up_objects = n
            * (ShareDeal::encoded_len(n)
                + Submission::encoded_len(2)
                + (n - 1) * RosterEcho::ENCODED_BYTES
                + UnmaskRelease::encoded_len(n));
        let signature = 32;
        let down_objects = n
            * (10
                + share_deliveries_len(n)
                + SurvivorRoster::ENCODED_BYTES
                + 2
                + signature
                + (n - 1) * RosterEcho::ENCODED_BYTES);
        assert_eq!(
            net.up_bytes + net.down_bytes,
            up_objects + down_objects + net.frames * FRAME_OVERHEAD_BYTES
        );
    }

    #[test]
    fn dropout_and_return_over_frames() {
        let mut net = net(5, 3);
        assert_eq!(net.epoch(1, &[]).unwrap().aggregate, vec![150, 15]);
        // Sensor 5 deals and masks, then its masked input is lost.
        let second = net.epoch(2, &[5]).unwrap();
        assert_eq!(second.aggregate, vec![100, 10]);
        assert_eq!(second.survivor_bitmap, 0b01111);
        // It returns in the next epoch.
        assert_eq!(net.epoch(3, &[]).unwrap().aggregate, vec![150, 15]);
    }

    #[test]
    fn a_sensor_cannot_submit_an_object_in_another_sensors_name() {
        let mut net = net(5, 3);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        // Sensor 2 builds its deal, then presents it under sensor 1's name:
        // sealed with its own key but naming sensor 1 as the dealer.
        let mut deal = None;
        for frame in &down[&2] {
            deal = net.sensors[1]
                .on_frame(
                    frame,
                    &[0, 0],
                    &mut net.rng,
                    &Signer,
                    &mut net.sensor_epochs[1],
                )
                .unwrap()
                .or(deal);
        }
        let (kind, mut object) = deal.unwrap();
        object[0] = 1;
        let frames = net.sensors[1].seal_object(kind, &object).unwrap();
        let mut result = Ok(None);
        for frame in &frames {
            result = net.gateway.on_frame(frame);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(Error::RosterMismatch));
    }

    #[test]
    fn frames_of_another_epoch_cluster_or_sensor_are_refused() {
        let mut net = net(3, 2);
        let down = net.gateway.advertise(4, &mut net.gateway_epoch).unwrap();
        let frame = &down[&1][0];
        // A sensor does not open a frame sealed for another sensor.
        assert_eq!(
            net.sensors[1].on_frame(
                frame,
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[1]
            ),
            Err(Error::Authentication)
        );
        let (kind, object) = net.sensors[0]
            .on_frame(
                frame,
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0],
            )
            .unwrap()
            .unwrap();
        let frames = net.sensors[0].seal_object(kind, &object).unwrap();
        let mut tampered = frames[0].clone();
        tampered[1] ^= 1;
        assert_eq!(net.gateway.on_frame(&tampered), Err(Error::Authentication));
        let mut tampered = frames[0].clone();
        tampered[4] ^= 1;
        assert_eq!(net.gateway.on_frame(&tampered), Err(Error::Replay));
        let mut tampered = frames[0].clone();
        tampered[2] = 9;
        assert_eq!(net.gateway.on_frame(&tampered), Err(Error::Authentication));
        // The advertisement cannot be replayed to the sensor.
        assert_eq!(
            net.sensors[0].on_frame(
                frame,
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0]
            ),
            Err(Error::Replay)
        );
    }

    #[test]
    fn objects_of_an_epoch_the_sensor_did_not_deal_in_are_refused() {
        let mut net = net(3, 2);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.exchange(down, &[]).unwrap();
        // The epoch fails at the gateway and the next one is advertised.
        // Sensor 1 misses that advertisement; sensors 2 and 3 do not.
        net.gateway.aggregator_mut().state = crate::protocol::AggregatorState::Failed;
        let mut down = net.gateway.advertise(2, &mut net.gateway_epoch).unwrap();
        down.remove(&1);
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.close_dealing().unwrap();
        assert!(!down.contains_key(&1));
        // Even a gateway that sends sensor 1 the deliveries of epoch 2
        // cannot make it mask with the secrets it dealt for epoch 1.
        let object = encode_share_deliveries(&(1..=3).collect(), &[]).unwrap();
        let frame = net
            .gateway
            .seal_fragment(1, ObjectKind::ShareDeliveries, &object, 0)
            .unwrap();
        assert_eq!(
            net.sensors[0].on_frame(
                &frame,
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0]
            ),
            Err(Error::InvalidState)
        );
        // The round of epoch 1 can no longer complete; its secrets are gone.
        assert_eq!(net.sensors[0].node().round_epoch(), None);
    }

    #[test]
    fn a_restarted_gateway_cannot_work_in_an_epoch_it_already_used() {
        let mut net = net(3, 2);
        let first = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        let mut recorded = Vec::new();
        for (sensor, frames) in &first {
            let index = usize::from(*sensor) - 1;
            let (kind, object) = net.sensors[index]
                .on_frame(
                    &frames[0],
                    &[0, 0],
                    &mut net.rng,
                    &Signer,
                    &mut net.sensor_epochs[index],
                )
                .unwrap()
                .unwrap();
            for frame in net.sensors[index].seal_object(kind, &object).unwrap() {
                net.gateway.on_frame(&frame).unwrap();
                recorded.push(frame);
            }
        }

        // The gateway restarts with the same link keys. Its epoch counter
        // survives; everything else is rebuilt.
        let links = || (1..=3).map(|sensor| (sensor, keys(sensor)));
        let resumed = Aggregator::resume(1, 1, 1..=3, 2, 2, [0; 32], net.gateway_epoch.0).unwrap();
        let mut gateway = GatewayRounds::new(resumed, GATEWAY, links());
        // Epoch 1 cannot be advertised again, so no downlink sequence
        // number of epoch 1 is sealed a second time under the same key.
        assert_eq!(
            gateway.advertise(1, &mut net.gateway_epoch),
            Err(Error::Replay)
        );
        // Recorded uplink frames of epoch 1 are not accepted again.
        assert_eq!(gateway.on_frame(&recorded[0]), Err(Error::Replay));
        let second = gateway.advertise(2, &mut net.gateway_epoch).unwrap();
        assert_ne!(second[&1][0][4..8], first[&1][0][4..8]);

        // A gateway rebuilt carelessly from epoch 0 is stopped by the
        // stored counter before it seals anything.
        let careless = Aggregator::new(1, 1, 1..=3, 2, 2, [0; 32]).unwrap();
        let mut gateway = GatewayRounds::new(careless, GATEWAY, links());
        for epoch in [1, 2] {
            assert_eq!(
                gateway.advertise(epoch, &mut net.gateway_epoch),
                Err(Error::Replay)
            );
        }
        assert!(gateway.advertise(3, &mut net.gateway_epoch).is_ok());
    }

    #[test]
    fn a_restarted_host_sensor_refuses_the_epoch_it_already_dealt() {
        let mut net = net(3, 2);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.sensors[0]
            .on_frame(
                &down[&1][0],
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0],
            )
            .unwrap()
            .unwrap();
        assert_eq!(net.sensor_epochs[0], VolatileEpoch(1));
        // Rebuilt from the stored epoch, the sensor refuses the frame at
        // its link. Rebuilt carelessly from epoch 0, it is stopped by the
        // stored counter before it deals a second time.
        let node = test_nodes(3, 2, 1).remove(0);
        let resumed = SecAggNode::resume(
            crate::aggregation::PairwiseRoots::new(
                1,
                1,
                1,
                (2..=3)
                    .map(|peer| {
                        (
                            peer,
                            *crate::aggregation::test_support::root_of_node(&node, peer),
                        )
                    })
                    .collect(),
            )
            .unwrap(),
            2,
            net.sensor_epochs[0].0,
        )
        .unwrap();
        let mut careful = SensorRounds::new(resumed, 1, GATEWAY, keys(1));
        assert_eq!(
            careful.on_frame(
                &down[&1][0],
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0],
            ),
            Err(Error::Replay)
        );
        let mut careless = SensorRounds::new(node, 1, GATEWAY, keys(1));
        assert_eq!(
            careless.on_frame(
                &down[&1][0],
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0],
            ),
            Err(Error::Replay)
        );
        assert_eq!(careless.node().last_epoch(), 0);
    }

    #[test]
    fn one_survivor_cannot_flood_or_repeat_its_echoes() {
        let mut net = net(5, 3);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.close_dealing().unwrap();
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.freeze_roster(&Signer).unwrap();
        // Sensor 5 answers the roster with each of its echoes repeated.
        let (kind, object) = net.sensors[4]
            .on_frame(
                &down[&5][0],
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[4],
            )
            .unwrap()
            .unwrap();
        assert_eq!(kind, ObjectKind::RosterEchoes);
        let flooded = object.repeat(40);
        let mut result = Ok(None);
        for frame in net.sensors[4].seal_object(kind, &flooded).unwrap() {
            result = net.gateway.on_frame(&frame);
        }
        assert_eq!(result, Err(Error::DuplicateId));
        assert!(net.gateway.aggregator().echoes_for(1).is_empty());
        // The aggregator takes one echo set per survivor.
        let echoes = decode_echoes(&object).unwrap();
        let aggregator = net.gateway.aggregator_mut();
        aggregator.relay_echoes(5, &echoes).unwrap();
        assert_eq!(aggregator.relay_echoes(5, &echoes), Err(Error::DuplicateId));
        assert_eq!(aggregator.echoes_for(1).len(), 1);
    }

    #[test]
    fn echoes_and_releases_are_bound_to_the_sensor_that_sent_them() {
        let mut net = net(5, 3);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.close_dealing().unwrap();
        net.exchange(down, &[]).unwrap();
        let mut down = net.gateway.freeze_roster(&Signer).unwrap();

        // Sensor 2 sends echoes that name sensor 1 as their sender.
        let frames = down.remove(&2).unwrap();
        let mut answer = None;
        for frame in &frames {
            answer = net.sensors[1]
                .on_frame(
                    frame,
                    &[0, 0],
                    &mut net.rng,
                    &Signer,
                    &mut net.sensor_epochs[1],
                )
                .unwrap()
                .or(answer);
        }
        let (kind, object) = answer.unwrap();
        let mut forged = object.clone();
        for echo in forged.chunks_exact_mut(RosterEcho::ENCODED_BYTES) {
            echo[0] = 1;
        }
        let mut result = Ok(None);
        for frame in net.sensors[1].seal_object(kind, &forged).unwrap() {
            result = net.gateway.on_frame(&frame);
        }
        assert_eq!(result, Err(Error::RosterMismatch));
        // The link delivers one echo set per sensor and epoch, so sensor 2
        // has spent its turn; its genuine echoes go in directly.
        net.gateway
            .aggregator_mut()
            .relay_echoes(2, &decode_echoes(&object).unwrap())
            .unwrap();
        net.exchange(down, &[]).unwrap();

        // Sensor 3 sends a release that names sensor 4 as its holder.
        let mut down = net.gateway.relay_echoes().unwrap();
        let frames = down.remove(&3).unwrap();
        let mut answer = None;
        for frame in &frames {
            answer = net.sensors[2]
                .on_frame(
                    frame,
                    &[0, 0],
                    &mut net.rng,
                    &Signer,
                    &mut net.sensor_epochs[2],
                )
                .unwrap()
                .or(answer);
        }
        let (kind, mut object) = answer.unwrap();
        assert_eq!(kind, ObjectKind::UnmaskRelease);
        object[0] = 4;
        let mut result = Ok(None);
        for frame in net.sensors[2].seal_object(kind, &object).unwrap() {
            result = net.gateway.on_frame(&frame);
        }
        assert_eq!(result, Err(Error::RosterMismatch));
        // The other four releases are enough.
        net.exchange(down, &[]).unwrap();
        assert_eq!(
            net.gateway.finalize(&Signer).unwrap().0.aggregate,
            vec![150, 15]
        );
    }

    #[test]
    fn links_keep_working_after_a_rekey() {
        let mut net = net(3, 2);
        assert_eq!(net.epoch(1, &[]).unwrap().aggregate, vec![60, 6]);
        // Sensor 1 and the gateway switch to fresh link keys. Sequence
        // numbers restart with the next epoch as usual; under new keys no
        // nonce can repeat.
        let fresh = SessionKeys {
            uplink: [0x77; 16],
            downlink: [0x88; 16],
        };
        net.sensors[0].set_link_keys(fresh.clone());
        net.gateway.set_link_keys(1, fresh).unwrap();
        assert_eq!(net.epoch(2, &[]).unwrap().aggregate, vec![60, 6]);

        // A sensor still on the old keys is not heard.
        net.sensors[0].set_link_keys(keys(1));
        let down = net.gateway.advertise(3, &mut net.gateway_epoch).unwrap();
        assert_eq!(
            net.sensors[0].on_frame(
                &down[&1][0],
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0],
            ),
            Err(Error::Authentication)
        );
        assert!(net.gateway.set_link_keys(9, keys(9)).is_err());
    }

    /// Corrupts every sealed share pair in an encoded deal of `members`
    /// members, leaving its structure and commitments intact.
    fn corrupt_sealed_shares(deal: &mut [u8], members: usize) {
        for holder in 0..members - 1 {
            deal[77 + 66 * members + 114 * holder + 10] ^= 1;
        }
    }

    #[test]
    fn a_dealer_that_seals_garbage_is_named_and_can_be_quarantined() {
        let mut net = net(5, 3);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        // Sensor 5 deals share pairs that no holder can open. The deal is
        // well formed, so the gateway cannot tell.
        for (sensor, frames) in down {
            let index = usize::from(sensor) - 1;
            let (kind, mut object) = net.sensors[index]
                .on_frame(
                    &frames[0],
                    &[0, 0],
                    &mut net.rng,
                    &Signer,
                    &mut net.sensor_epochs[index],
                )
                .unwrap()
                .unwrap();
            if sensor == 5 {
                corrupt_sealed_shares(&mut object, 5);
            }
            for frame in net.sensors[index].seal_object(kind, &object).unwrap() {
                net.gateway.on_frame(&frame).unwrap();
            }
        }
        let down = net.gateway.close_dealing().unwrap();
        net.exchange(down, &[]).unwrap();
        // Every other participant reports sensor 5 with its masked input.
        let complaints = net.gateway.aggregator().deal_complaints();
        assert_eq!(complaints.len(), 1);
        assert_eq!(complaints[&5], BTreeSet::from([1, 2, 3, 4]));
        assert_eq!(
            net.gateway.aggregator().suspect_dealers(),
            BTreeSet::from([5])
        );
        for sensor in &net.sensors[..4] {
            assert_eq!(sensor.rejected_shares(), 1);
        }

        // The epoch cannot finish: sensor 5's self-mask seed has one share.
        let down = net.gateway.freeze_roster(&Signer).unwrap();
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.relay_echoes().unwrap();
        net.exchange(down, &[]).unwrap();
        assert!(matches!(
            net.gateway.finalize(&Signer),
            Err(Error::Threshold {
                got: 1,
                required: 3
            })
        ));

        // The operator quarantines the named dealer. The next epoch runs
        // without it and is exact.
        net.gateway.aggregator_mut().abort_epoch();
        net.gateway.aggregator_mut().quarantine(5).unwrap();
        assert!(net.gateway.aggregator_mut().quarantine(9).is_err());
        let down = net.gateway.advertise(2, &mut net.gateway_epoch).unwrap();
        for (sensor, frames) in down {
            let index = usize::from(sensor) - 1;
            let (kind, object) = net.sensors[index]
                .on_frame(
                    &frames[0],
                    &[0, 0],
                    &mut net.rng,
                    &Signer,
                    &mut net.sensor_epochs[index],
                )
                .unwrap()
                .unwrap();
            let mut result = Ok(None);
            for frame in net.sensors[index].seal_object(kind, &object).unwrap() {
                result = net.gateway.on_frame(&frame);
            }
            assert_eq!(result.is_err(), sensor == 5);
            if sensor == 5 {
                assert_eq!(result, Err(Error::Quarantined));
            }
        }
        let down = net.gateway.close_dealing().unwrap();
        assert_eq!(down.len(), 4);
        net.exchange(down, &[]).unwrap();
        assert!(net.gateway.aggregator().deal_complaints().is_empty());
        let down = net.gateway.freeze_roster(&Signer).unwrap();
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.relay_echoes().unwrap();
        net.exchange(down, &[]).unwrap();
        let attestation = net.gateway.finalize(&Signer).unwrap().0;
        assert_eq!(attestation.aggregate, vec![100, 10]);
        assert_eq!(attestation.survivor_bitmap, 0b01111);
        net.gateway.aggregator_mut().release_quarantine(5);
        assert!(net.gateway.aggregator().quarantined().is_empty());
    }

    #[test]
    fn complaints_below_the_collusion_bound_do_not_name_a_dealer() {
        // Five sensors with threshold four tolerate two colluding sensors,
        // so two complaints may both be lies.
        let mut net = net(5, 4);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.exchange(down, &[]).unwrap();
        net.gateway.close_dealing().unwrap();
        let aggregator = net.gateway.aggregator_mut();
        aggregator
            .record_complaints(1, &BTreeSet::from([3]))
            .unwrap();
        aggregator
            .record_complaints(2, &BTreeSet::from([3, 4]))
            .unwrap();
        assert!(aggregator.suspect_dealers().is_empty());
        aggregator
            .record_complaints(5, &BTreeSet::from([3]))
            .unwrap();
        assert_eq!(aggregator.suspect_dealers(), BTreeSet::from([3]));
        // One report per participant; nobody reports itself or a stranger.
        assert_eq!(
            aggregator.record_complaints(1, &BTreeSet::from([4])),
            Err(Error::DuplicateId)
        );
        assert_eq!(
            aggregator.record_complaints(4, &BTreeSet::from([4])),
            Err(Error::RosterMismatch)
        );
        assert_eq!(
            aggregator.record_complaints(4, &BTreeSet::from([9])),
            Err(Error::RosterMismatch)
        );
        assert_eq!(aggregator.deal_complaints()[&3].len(), 3);
    }

    #[test]
    fn a_holder_that_reports_too_many_dealers_is_set_aside() {
        // Five sensors with threshold three: the collusion bound is zero
        // and the attribution rule assumes at most one faulty sensor.
        let mut net = net(5, 3);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.exchange(down, &[]).unwrap();
        net.gateway.close_dealing().unwrap();
        let aggregator = net.gateway.aggregator_mut();
        assert_eq!(aggregator.fault_bound(), 1);
        // Sensor 2 reports every other dealer. No dealer is named; the
        // reporter is.
        aggregator
            .record_complaints(2, &BTreeSet::from([1, 3, 4, 5]))
            .unwrap();
        assert!(aggregator.suspect_dealers().is_empty());
        assert_eq!(aggregator.suspect_holders(), BTreeSet::from([2]));
        // One further complaint about one dealer resolves nothing: either
        // end of that pair, or the relay, may be at fault.
        aggregator
            .record_complaints(1, &BTreeSet::from([3]))
            .unwrap();
        assert!(aggregator.suspect_dealers().is_empty());
        assert_eq!(aggregator.deal_complaints()[&3], BTreeSet::from([1, 2]));
        // A second honest holder settles it, whatever sensor 2 said.
        aggregator
            .record_complaints(4, &BTreeSet::from([3]))
            .unwrap();
        assert_eq!(aggregator.suspect_dealers(), BTreeSet::from([3]));
        assert_eq!(aggregator.suspect_holders(), BTreeSet::from([2]));
    }

    #[test]
    fn a_masked_input_with_an_invalid_complaint_is_not_recorded() {
        let mut net = net(5, 3);
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        net.exchange(down, &[]).unwrap();
        let down = net.gateway.close_dealing().unwrap();
        // Sensor 1 appends a complaint that names itself; sensor 2 one that
        // names a sensor outside the roster.
        for (sensor, bitmap) in [(1u16, 0b00001u64), (2, 1 << 8)] {
            let index = usize::from(sensor) - 1;
            let mut answer = None;
            for frame in &down[&sensor] {
                answer = net.sensors[index]
                    .on_frame(
                        frame,
                        &[7, 7],
                        &mut net.rng,
                        &Signer,
                        &mut net.sensor_epochs[index],
                    )
                    .unwrap()
                    .or(answer);
            }
            let (kind, mut object) = answer.unwrap();
            assert_eq!(kind, ObjectKind::MaskedInput);
            object.extend_from_slice(&bitmap.to_le_bytes());
            let mut result = Ok(None);
            for frame in net.sensors[index].seal_object(kind, &object).unwrap() {
                result = net.gateway.on_frame(&frame);
            }
            assert_eq!(result, Err(Error::RosterMismatch));
        }
        assert!(net.gateway.aggregator().deal_complaints().is_empty());
        // Neither input was accepted: the remaining three sensors are the
        // survivors, and sensors 1 and 2 count as dropouts.
        let rest: BTreeMap<NodeId, Vec<Vec<u8>>> =
            down.into_iter().filter(|(sensor, _)| *sensor > 2).collect();
        net.exchange(rest, &[]).unwrap();
        net.gateway.freeze_roster(&Signer).unwrap();
        assert_eq!(
            net.gateway
                .aggregator()
                .signed_roster()
                .unwrap()
                .roster
                .survivors,
            BTreeSet::from([3, 4, 5])
        );
        // A complaint is refused outside the collecting round.
        assert_eq!(
            net.gateway
                .aggregator_mut()
                .record_complaints(3, &BTreeSet::from([4])),
            Err(Error::InvalidState)
        );
    }

    #[test]
    fn quarantine_keeps_a_quorum_of_dealers() {
        let mut net = net(5, 3);
        let aggregator = net.gateway.aggregator_mut();
        aggregator.quarantine(1).unwrap();
        aggregator.quarantine(2).unwrap();
        // Repeating a quarantine changes nothing; a third would leave two
        // dealers for a threshold of three.
        aggregator.quarantine(2).unwrap();
        assert_eq!(
            aggregator.quarantine(3),
            Err(Error::Threshold {
                got: 2,
                required: 3
            })
        );
        assert_eq!(aggregator.quarantined(), &BTreeSet::from([1, 2]));
        // Quarantine applies to the epoch being dealt as well.
        let down = net.gateway.advertise(1, &mut net.gateway_epoch).unwrap();
        assert!(matches!(net.exchange(down, &[]), Err(Error::Quarantined)));
    }

    #[test]
    fn the_complaint_bitmap_has_one_encoding() {
        let input = vec![2u8; 1 + 8 + 32];
        assert_eq!(
            split_masked_input(&input).unwrap(),
            (&input[..], BTreeSet::new())
        );
        let mut with = input.clone();
        with.extend_from_slice(&0b10100u64.to_le_bytes());
        assert_eq!(
            split_masked_input(&with).unwrap(),
            (&input[..], BTreeSet::from([3, 5]))
        );
        // An empty bitmap must be left out, and no other length is valid.
        let mut empty = input.clone();
        empty.extend_from_slice(&[0; 8]);
        assert_eq!(split_masked_input(&empty), Err(Error::InvalidFrame));
        assert_eq!(
            split_masked_input(&with[..with.len() - 1]),
            Err(Error::InvalidFrame)
        );
        assert_eq!(split_masked_input(&[]), Err(Error::InvalidFrame));
    }

    #[test]
    fn an_advertisement_with_a_foreign_threshold_is_refused() {
        let mut net = net(5, 3);
        // A gateway configured with another threshold for the same roster.
        let other = Aggregator::new(1, 1, 1..=5, 4, 2, [0; 32]).unwrap();
        let mut rogue = GatewayRounds::new(other, GATEWAY, [(1, keys(1))]);
        let down = rogue.advertise(1, &mut VolatileEpoch::default()).unwrap();
        assert_eq!(
            net.sensors[0].on_frame(
                &down[&1][0],
                &[0, 0],
                &mut net.rng,
                &Signer,
                &mut net.sensor_epochs[0]
            ),
            Err(Error::InvalidConfig("advertised context differs"))
        );
        assert_eq!(net.sensors[0].node().last_epoch(), 0);
    }

    #[test]
    fn delivery_and_echo_bundles_round_trip() {
        let mut nodes = test_nodes(4, 3, 1);
        let mut rng = TestEntropy::new(1);
        let deals: Vec<ShareDeal> = nodes
            .iter_mut()
            .map(|node| node.deal(1, &mut rng).unwrap())
            .collect();
        let participants: BTreeSet<NodeId> = (1..=4).collect();
        let deliveries: Vec<ShareDelivery> = deals[1..]
            .iter()
            .map(|deal| deal.delivery_for(1).unwrap())
            .collect();
        let object = encode_share_deliveries(&participants, &deliveries).unwrap();
        assert_eq!(object.len(), share_deliveries_len(4));
        assert_eq!(
            decode_share_deliveries(&object).unwrap(),
            (participants, deliveries)
        );
        assert_eq!(
            decode_share_deliveries(&object[..object.len() - 1]),
            Err(Error::InvalidFrame)
        );
        assert_eq!(
            decode_share_deliveries(&object[..7]),
            Err(Error::InvalidFrame)
        );
        let echoes = vec![
            RosterEcho {
                sender: 1,
                recipient: 2,
                tag: [3; 16],
            };
            3
        ];
        assert_eq!(decode_echoes(&encode_echoes(&echoes)).unwrap(), echoes);
        assert_eq!(decode_echoes(&[0; 21]), Err(Error::InvalidFrame));
    }
}
