//! Authenticated, fragmented transport for aggregation objects.
//!
//! Every object of an aggregation epoch travels as a sequence of frames on
//! a sensor's link with the gateway. A frame is
//!
//! ```text
//! header(12) ‖ Ascon-AEAD128( kind(1) ‖ offset(2) ‖ total(2) ‖ bytes(1..=64) )
//! ```
//!
//! sealed under the directional link key with the header as associated
//! data. Each fragment is authenticated on its own and bound to its sender,
//! epoch, object kind, offset and object length, so the reassembled object
//! needs no separate digest. The receiver checks the replay window before
//! it opens a frame and commits the sequence number only after the tag
//! verifies.
//!
//! A sender numbers its frames from 1 in every epoch. A lost fragment is
//! sent again under a fresh sequence number, never by repeating a frame, so
//! no nonce is used twice. One object of each kind is sent per epoch and
//! kinds arrive in round order.
//!
//! The allocation-free mirror for sensors is `garudanet_core::link`. The
//! two are tested against each other in `backend/tests/core_secagg.rs`.

use std::collections::BTreeMap;

use crate::{
    Epoch, NodeId,
    crypto::AeadKey,
    error::{Error, Result},
    fragment::FRAGMENT_SIZE,
    frame::{HEADER_LEN, Header, MessageType, ReplayWindow, VERSION, open_frame, seal_frame},
};

pub const UPLINK: u8 = 0;
pub const DOWNLINK: u8 = 1;
/// Object kind, offset and total length in front of the fragment bytes.
pub const FRAGMENT_HEADER_BYTES: usize = 5;
const TAG_BYTES: usize = 16;
/// Bytes a fragment adds on the air: frame header, fragment header, tag.
pub const FRAME_OVERHEAD_BYTES: usize = HEADER_LEN + FRAGMENT_HEADER_BYTES + TAG_BYTES;
/// Largest link frame. It fits an IEEE 802.15.4 payload.
pub const MAX_FRAME_BYTES: usize = FRAME_OVERHEAD_BYTES + FRAGMENT_SIZE;

/// The objects of one aggregation epoch, in the order they are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ObjectKind {
    /// Gateway to sensor: the epoch context.
    EpochAdvert = 1,
    /// Sensor to gateway: the share deal.
    ShareDeal = 2,
    /// Gateway to sensor: participant bitmap, then one share delivery per
    /// other participant.
    ShareDeliveries = 3,
    /// Sensor to gateway: the masked input.
    MaskedInput = 4,
    /// Gateway to sensor: the signed survivor roster.
    SurvivorRoster = 5,
    /// Sensor to gateway: one roster echo per other survivor.
    RosterEchoes = 6,
    /// Gateway to sensor: the echoes addressed to this sensor.
    EchoRelay = 7,
    /// Sensor to gateway: the share release.
    UnmaskRelease = 8,
}

impl TryFrom<u8> for ObjectKind {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self> {
        Ok(match value {
            1 => Self::EpochAdvert,
            2 => Self::ShareDeal,
            3 => Self::ShareDeliveries,
            4 => Self::MaskedInput,
            5 => Self::SurvivorRoster,
            6 => Self::RosterEchoes,
            7 => Self::EchoRelay,
            8 => Self::UnmaskRelease,
            _ => return Err(Error::InvalidFrame),
        })
    }
}

impl ObjectKind {
    /// Direction the object travels in.
    pub fn direction(self) -> u8 {
        match self {
            Self::EpochAdvert | Self::ShareDeliveries | Self::SurvivorRoster | Self::EchoRelay => {
                DOWNLINK
            }
            Self::ShareDeal | Self::MaskedInput | Self::RosterEchoes | Self::UnmaskRelease => {
                UPLINK
            }
        }
    }

    /// Message type carried in the frame header.
    pub fn message_type(self) -> MessageType {
        match self {
            Self::EpochAdvert => MessageType::R0,
            Self::ShareDeal | Self::ShareDeliveries => MessageType::R1,
            Self::MaskedInput => MessageType::R2,
            Self::SurvivorRoster | Self::RosterEchoes | Self::EchoRelay => MessageType::R3,
            Self::UnmaskRelease => MessageType::R4,
        }
    }
}

/// Number of frames an object of `len` bytes needs.
pub fn fragment_count(len: usize) -> usize {
    len.div_ceil(FRAGMENT_SIZE)
}

/// Bytes on the air for an object of `len` bytes, frame overhead included.
pub fn framed_len(len: usize) -> usize {
    len + fragment_count(len) * FRAME_OVERHEAD_BYTES
}

/// Sending half of a link. It owns the per-epoch sequence counter, which is
/// the only thing that keeps AEAD nonces unique. The counter restarts with
/// every epoch; a sender that loses it within an epoch must stay silent
/// until the next one.
#[derive(Debug, Clone)]
pub struct ObjectSender {
    cluster: u8,
    source: NodeId,
    direction: u8,
    epoch: Epoch,
    next_sequence: u32,
}

impl ObjectSender {
    /// `floor_epoch` is the highest epoch this sender may already have used.
    pub fn new(cluster: u8, source: NodeId, direction: u8, floor_epoch: Epoch) -> Self {
        Self {
            cluster,
            source,
            direction,
            epoch: floor_epoch,
            next_sequence: 0,
        }
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Moves to a later epoch and restarts the sequence counter.
    pub fn start_epoch(&mut self, epoch: Epoch) -> Result<()> {
        if epoch <= self.epoch {
            return Err(Error::Replay);
        }
        self.epoch = epoch;
        self.next_sequence = 1;
        Ok(())
    }

    /// Seals fragment `index` of `object` under a fresh sequence number.
    /// Calling it again for the same index retransmits a lost fragment.
    pub fn seal_fragment(
        &mut self,
        key: &AeadKey,
        kind: ObjectKind,
        object: &[u8],
        index: usize,
    ) -> Result<Vec<u8>> {
        if kind.direction() != self.direction || self.next_sequence == 0 {
            return Err(Error::InvalidState);
        }
        if object.is_empty() || object.len() > usize::from(u16::MAX) {
            return Err(Error::InvalidFrame);
        }
        let start = index
            .checked_mul(FRAGMENT_SIZE)
            .filter(|start| *start < object.len())
            .ok_or(Error::FragmentConflict)?;
        let bytes = &object[start..object.len().min(start + FRAGMENT_SIZE)];

        // The sequence number is spent whether or not sealing succeeds.
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).ok_or(Error::InvalidState)?;
        let mut plaintext = Vec::with_capacity(FRAGMENT_HEADER_BYTES + bytes.len());
        plaintext.push(kind as u8);
        plaintext.extend_from_slice(&(start as u16).to_le_bytes());
        plaintext.extend_from_slice(&(object.len() as u16).to_le_bytes());
        plaintext.extend_from_slice(bytes);
        seal_frame(
            Header {
                message_type: kind.message_type(),
                cluster: self.cluster,
                source: self.source,
                epoch: self.epoch,
                sequence,
            },
            self.direction,
            key,
            &plaintext,
        )
    }

    /// Seals every fragment of `object`, in order.
    pub fn seal_object(
        &mut self,
        key: &AeadKey,
        kind: ObjectKind,
        object: &[u8],
    ) -> Result<Vec<Vec<u8>>> {
        (0..fragment_count(object.len()).max(1))
            .map(|index| self.seal_fragment(key, kind, object, index))
            .collect()
    }
}

/// Header fields read before authentication.
struct RawHeader {
    cluster: u8,
    source: NodeId,
    epoch: Epoch,
    sequence: u32,
}

/// Receiving half of a link.
///
/// It accepts frames of the newest epoch it has authenticated and of no
/// older one. Within an epoch it reassembles one object at a time: a
/// fragment of a later kind abandons an unfinished earlier one, a fragment
/// of an earlier kind is dropped, and a completed object is reported once.
#[derive(Debug, Clone)]
pub struct ObjectReceiver {
    cluster: u8,
    source: NodeId,
    direction: u8,
    max_object_bytes: usize,
    epoch: Epoch,
    /// False until a frame of an epoch above the floor has been accepted.
    started: bool,
    window: ReplayWindow,
    kind: u8,
    total: u16,
    chunks: BTreeMap<u16, Vec<u8>>,
    delivered: bool,
}

impl ObjectReceiver {
    /// `source` is the identifier the peer puts in its frame headers.
    /// `floor_epoch` is the last epoch already consumed: no frame of that
    /// epoch or an earlier one is accepted.
    pub fn new(
        cluster: u8,
        source: NodeId,
        direction: u8,
        floor_epoch: Epoch,
        max_object_bytes: usize,
    ) -> Self {
        Self {
            cluster,
            source,
            direction,
            max_object_bytes: max_object_bytes.min(usize::from(u16::MAX)),
            epoch: floor_epoch,
            started: false,
            window: ReplayWindow::default(),
            kind: 0,
            total: 0,
            chunks: BTreeMap::new(),
            delivered: false,
        }
    }

    /// Newest epoch a frame has been authenticated for.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn push(&mut self, offset: u16, total: u16, bytes: &[u8]) -> Result<()> {
        let start = usize::from(offset);
        let end = start + bytes.len();
        if total != self.total
            || start % FRAGMENT_SIZE != 0
            || bytes.is_empty()
            || bytes.len() > FRAGMENT_SIZE
            || end > usize::from(total)
            // Every fragment but the last is full, so offsets cannot overlap.
            || (end < usize::from(total) && bytes.len() != FRAGMENT_SIZE)
        {
            return Err(Error::FragmentConflict);
        }
        match self.chunks.get(&offset) {
            Some(existing) if existing == bytes => Ok(()),
            Some(_) => Err(Error::FragmentConflict),
            None => {
                self.chunks.insert(offset, bytes.to_vec());
                Ok(())
            }
        }
    }

    /// Authenticates one frame and adds its fragment to the object being
    /// reassembled. Returns an object this frame completed.
    pub fn accept(&mut self, key: &AeadKey, frame: &[u8]) -> Result<Option<(ObjectKind, Vec<u8>)>> {
        if frame.len() <= FRAME_OVERHEAD_BYTES || frame.len() > MAX_FRAME_BYTES {
            return Err(Error::InvalidFrame);
        }
        // The unauthenticated header is read field by field, as the sensor
        // core reads it: the message type is judged only once the tag has
        // verified, so both implementations refuse a frame for one reason.
        if frame[0] >> 4 != VERSION {
            return Err(Error::InvalidFrame);
        }
        let header = RawHeader {
            cluster: frame[1],
            source: u16::from_le_bytes([frame[2], frame[3]]),
            epoch: u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]),
            sequence: u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]),
        };
        if header.cluster != self.cluster || header.source != self.source {
            return Err(Error::Authentication);
        }
        let same_epoch = self.started && header.epoch == self.epoch;
        if header.epoch < self.epoch || (header.epoch == self.epoch && !self.started) {
            return Err(Error::Replay);
        }
        if same_epoch {
            self.window
                .precheck(header.epoch, header.epoch, header.sequence)?;
        }
        let (opened, plaintext) = open_frame(frame, self.direction, key)?;
        // Authenticated: only now may the frame change any state.
        self.window
            .commit(header.epoch, header.epoch, header.sequence)?;
        if !same_epoch {
            self.epoch = header.epoch;
            self.started = true;
            self.kind = 0;
            self.total = 0;
            self.chunks.clear();
            self.delivered = false;
        }
        if plaintext.len() <= FRAGMENT_HEADER_BYTES {
            return Err(Error::InvalidFrame);
        }
        let kind = ObjectKind::try_from(plaintext[0])?;
        if kind.direction() != self.direction || kind.message_type() != opened.message_type {
            return Err(Error::InvalidFrame);
        }
        let offset = u16::from_le_bytes([plaintext[1], plaintext[2]]);
        let total = u16::from_le_bytes([plaintext[3], plaintext[4]]);
        let bytes = &plaintext[FRAGMENT_HEADER_BYTES..];

        if (kind as u8) < self.kind {
            return Ok(None);
        }
        if (kind as u8) > self.kind {
            if total == 0 || usize::from(total) > self.max_object_bytes {
                return Err(Error::InvalidFrame);
            }
            self.kind = kind as u8;
            self.total = total;
            self.chunks.clear();
            self.delivered = false;
        }
        if self.delivered {
            return Ok(None);
        }
        self.push(offset, total, bytes)?;
        if self.chunks.len() < fragment_count(usize::from(self.total)) {
            return Ok(None);
        }
        self.delivered = true;
        let object = std::mem::take(&mut self.chunks)
            .into_values()
            .flatten()
            .collect();
        Ok(Some((kind, object)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: AeadKey = [7; 16];
    const GATEWAY: NodeId = 100;

    fn object(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index * 13 + 5) as u8).collect()
    }

    fn sender(epoch: Epoch) -> ObjectSender {
        let mut sender = ObjectSender::new(1, GATEWAY, DOWNLINK, 0);
        sender.start_epoch(epoch).unwrap();
        sender
    }

    #[test]
    fn frame_sizes_and_kinds_follow_the_wire_format() {
        assert_eq!(FRAME_OVERHEAD_BYTES, 33);
        assert_eq!(MAX_FRAME_BYTES, 97);
        assert_eq!(fragment_count(5_723), 90);
        assert_eq!(framed_len(5_723), 5_723 + 90 * 33);
        assert_eq!(framed_len(49), 82);
        for value in 1..=8u8 {
            let kind = ObjectKind::try_from(value).unwrap();
            assert_eq!(kind as u8, value);
            assert_eq!(kind.direction(), value % 2);
        }
        assert_eq!(ObjectKind::try_from(0), Err(Error::InvalidFrame));
        assert_eq!(ObjectKind::try_from(9), Err(Error::InvalidFrame));
        assert_eq!(ObjectKind::UnmaskRelease.message_type(), MessageType::R4);
    }

    #[test]
    fn object_is_reassembled_out_of_order_and_reported_once() {
        let mut tx = sender(3);
        let mut rx = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 2, 512);
        let object = object(300);
        let frames = tx
            .seal_object(&KEY, ObjectKind::ShareDeliveries, &object)
            .unwrap();
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[0].len(), MAX_FRAME_BYTES);
        assert_eq!(
            frames.iter().map(Vec::len).sum::<usize>(),
            framed_len(object.len())
        );
        for index in [3usize, 0, 4, 1] {
            assert_eq!(rx.accept(&KEY, &frames[index]), Ok(None));
        }
        assert_eq!(
            rx.accept(&KEY, &frames[2]),
            Ok(Some((ObjectKind::ShareDeliveries, object.clone())))
        );
        // A replayed frame is refused; a retransmission under a new
        // sequence number is accepted and changes nothing.
        assert_eq!(rx.accept(&KEY, &frames[2]), Err(Error::Replay));
        let again = tx
            .seal_fragment(&KEY, ObjectKind::ShareDeliveries, &object, 2)
            .unwrap();
        assert_eq!(rx.accept(&KEY, &again), Ok(None));
    }

    #[test]
    fn lost_fragment_is_retransmitted_under_a_fresh_sequence_number() {
        let mut tx = sender(1);
        let mut rx = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 0, 512);
        let object = object(200);
        let frames = tx
            .seal_object(&KEY, ObjectKind::SurvivorRoster, &object)
            .unwrap();
        for index in [0usize, 2, 3] {
            assert_eq!(rx.accept(&KEY, &frames[index]), Ok(None));
        }
        let retry = tx
            .seal_fragment(&KEY, ObjectKind::SurvivorRoster, &object, 1)
            .unwrap();
        assert_ne!(retry[8..12], frames[1][8..12]);
        assert_eq!(
            rx.accept(&KEY, &retry),
            Ok(Some((ObjectKind::SurvivorRoster, object)))
        );
    }

    #[test]
    fn tampering_wrong_key_and_wrong_link_fail_before_any_state_changes() {
        let mut tx = sender(1);
        let mut rx = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 0, 512);
        let object = object(40);
        let frame = tx
            .seal_fragment(&KEY, ObjectKind::EpochAdvert, &object, 0)
            .unwrap();
        for index in [0usize, 5, 9, 14, 20, 72] {
            let mut tampered = frame.clone();
            tampered[index] ^= 0x10;
            assert!(rx.accept(&KEY, &tampered).is_err(), "byte {index}");
        }
        assert_eq!(rx.accept(&[8; 16], &frame), Err(Error::Authentication));
        let mut other = ObjectReceiver::new(1, 7, DOWNLINK, 0, 512);
        assert_eq!(other.accept(&KEY, &frame), Err(Error::Authentication));
        let mut uplink = ObjectReceiver::new(1, GATEWAY, UPLINK, 0, 512);
        assert_eq!(uplink.accept(&KEY, &frame), Err(Error::Authentication));
        assert_eq!(rx.accept(&KEY, &frame[..33]), Err(Error::InvalidFrame));
        // None of the failures consumed the sequence number or the epoch.
        assert_eq!(rx.epoch(), 0);
        assert_eq!(
            rx.accept(&KEY, &frame),
            Ok(Some((ObjectKind::EpochAdvert, object)))
        );
    }

    #[test]
    fn epochs_only_move_forward_and_a_reset_does_not_reopen_one() {
        let object = object(10);
        let mut tx = sender(4);
        let old = tx
            .seal_fragment(&KEY, ObjectKind::EpochAdvert, &object, 0)
            .unwrap();
        tx.start_epoch(5).unwrap();
        let new = tx
            .seal_fragment(&KEY, ObjectKind::EpochAdvert, &object, 0)
            .unwrap();
        assert_eq!(tx.start_epoch(5), Err(Error::Replay));

        let mut rx = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 3, 64);
        assert!(matches!(rx.accept(&KEY, &new), Ok(Some(_))));
        assert_eq!(rx.accept(&KEY, &old), Err(Error::Replay));
        assert_eq!(rx.epoch(), 5);
        let mut restarted = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 5, 64);
        assert_eq!(restarted.accept(&KEY, &new), Err(Error::Replay));
    }

    #[test]
    fn kinds_advance_in_round_order_within_an_epoch() {
        let mut tx = sender(1);
        let mut rx = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 0, 512);
        let bytes = object(100);
        let advert = tx
            .seal_fragment(&KEY, ObjectKind::EpochAdvert, &bytes[..10], 0)
            .unwrap();
        let deliveries = tx
            .seal_object(&KEY, ObjectKind::ShareDeliveries, &bytes)
            .unwrap();
        let roster = tx
            .seal_fragment(&KEY, ObjectKind::SurvivorRoster, &bytes[..30], 0)
            .unwrap();
        let late_advert = tx
            .seal_fragment(&KEY, ObjectKind::EpochAdvert, &bytes[..10], 0)
            .unwrap();

        assert!(matches!(rx.accept(&KEY, &advert), Ok(Some(_))));
        assert_eq!(rx.accept(&KEY, &deliveries[0]), Ok(None));
        assert_eq!(
            rx.accept(&KEY, &roster),
            Ok(Some((ObjectKind::SurvivorRoster, bytes[..30].to_vec())))
        );
        assert_eq!(rx.accept(&KEY, &deliveries[1]), Ok(None));
        assert_eq!(rx.accept(&KEY, &late_advert), Ok(None));
    }

    #[test]
    fn a_stale_frame_with_an_unknown_message_type_is_a_replay() {
        // Epoch 0 is at the floor, so the frame is refused as stale before
        // its message type, here 0x0 and 0xF, is looked at. The sensor core
        // gives the same answer (`backend/tests/core_secagg.rs`).
        let mut uplink = ObjectReceiver::new(1, 9, UPLINK, 0, 512);
        let mut frame = vec![0u8; 34];
        frame[..4].copy_from_slice(&[0x10, 1, 9, 0]);
        assert_eq!(uplink.accept(&KEY, &frame), Err(Error::Replay));
        let mut downlink = ObjectReceiver::new(1, GATEWAY, DOWNLINK, 0, 512);
        frame[..4].copy_from_slice(&[0x1f, 1, 100, 0]);
        assert_eq!(downlink.accept(&KEY, &frame), Err(Error::Replay));
        // A later epoch gets as far as the tag and fails there.
        frame[4] = 1;
        assert!(matches!(
            downlink.accept(&KEY, &frame),
            Err(Error::InvalidFrame | Error::Authentication)
        ));
    }

    #[test]
    fn sender_and_receiver_refuse_misuse() {
        let mut idle = ObjectSender::new(1, 7, UPLINK, 0);
        assert_eq!(
            idle.seal_fragment(&KEY, ObjectKind::ShareDeal, &[1; 10], 0),
            Err(Error::InvalidState)
        );
        idle.start_epoch(1).unwrap();
        assert_eq!(
            idle.seal_fragment(&KEY, ObjectKind::EpochAdvert, &[1; 10], 0),
            Err(Error::InvalidState)
        );
        assert_eq!(
            idle.seal_fragment(&KEY, ObjectKind::ShareDeal, &[1; 10], 1),
            Err(Error::FragmentConflict)
        );
        assert_eq!(
            idle.seal_object(&KEY, ObjectKind::ShareDeal, &[]),
            Err(Error::InvalidFrame)
        );
        // An object larger than the receiver allows is refused, and so are
        // fragments that disagree about the object.
        let mut rx = ObjectReceiver::new(1, 7, UPLINK, 0, 64);
        let big = idle
            .seal_fragment(&KEY, ObjectKind::ShareDeal, &[7; 100], 0)
            .unwrap();
        assert_eq!(rx.accept(&KEY, &big), Err(Error::InvalidFrame));
        let mut rx = ObjectReceiver::new(1, 7, UPLINK, 0, 512);
        let first = idle
            .seal_fragment(&KEY, ObjectKind::MaskedInput, &[7; 100], 0)
            .unwrap();
        let other_total = idle
            .seal_fragment(&KEY, ObjectKind::MaskedInput, &[7; 120], 1)
            .unwrap();
        let conflicting = idle
            .seal_fragment(&KEY, ObjectKind::MaskedInput, &[9; 100], 0)
            .unwrap();
        assert_eq!(rx.accept(&KEY, &first), Ok(None));
        assert_eq!(rx.accept(&KEY, &other_total), Err(Error::FragmentConflict));
        assert_eq!(rx.accept(&KEY, &conflicting), Err(Error::FragmentConflict));
    }
}
