//! Authenticated, fragmented transport for aggregation objects.
//!
//! Every object of an aggregation epoch travels as a sequence of frames on
//! the sensor's link with the gateway. A frame is
//!
//! ```text
//! header(12) ‖ Ascon-AEAD128( kind(1) ‖ offset(2) ‖ total(2) ‖ bytes(1..=64) )
//! ```
//!
//! sealed under the directional link key with the header as associated
//! data and the nonce `(cluster, source, direction, epoch, sequence)`. Each
//! fragment is therefore authenticated on its own and bound to its sender,
//! epoch, object kind, offset and object length. The receiver checks the
//! replay window before it opens a frame and commits the sequence number
//! only after the tag verifies.
//!
//! A sender numbers its frames from 1 in every epoch. A lost fragment is
//! sent again under a fresh sequence number, never by repeating a frame, so
//! no nonce is used twice. One object of each kind is sent per epoch and
//! kinds arrive in round order, which lets a sensor reassemble them one at
//! a time in a single fixed buffer.
//!
//! The host mirror is `backend/src/transport.rs`.

use crate::{
    AEAD_TAG_BYTES, DOWNLINK, Error, FRAGMENT_BYTES, FRAME_HEADER_BYTES, FrameHeader, KeyHandle,
    ObjectBuffer, ProtectedKeyStore, RadioFrame, ReplayWindow, Result, UPLINK,
};

/// Object kind, offset and total length in front of the fragment bytes.
pub const FRAGMENT_HEADER_BYTES: usize = 5;
/// Bytes a fragment adds on the air: frame header, fragment header, tag.
pub const LINK_FRAME_OVERHEAD_BYTES: usize =
    FRAME_HEADER_BYTES + FRAGMENT_HEADER_BYTES + AEAD_TAG_BYTES;
/// Largest link frame. It fits an IEEE 802.15.4 payload.
pub const MAX_LINK_FRAME_BYTES: usize = LINK_FRAME_OVERHEAD_BYTES + FRAGMENT_BYTES;

/// Header message types of the aggregation rounds.
pub const MESSAGE_TYPE_R4: u8 = 0x7;
pub const MESSAGE_TYPE_R0: u8 = 0x8;
pub const MESSAGE_TYPE_R1: u8 = 0x9;
pub const MESSAGE_TYPE_R2: u8 = 0xA;
pub const MESSAGE_TYPE_R3: u8 = 0xB;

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

impl ObjectKind {
    pub fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            1 => Self::EpochAdvert,
            2 => Self::ShareDeal,
            3 => Self::ShareDeliveries,
            4 => Self::MaskedInput,
            5 => Self::SurvivorRoster,
            6 => Self::RosterEchoes,
            7 => Self::EchoRelay,
            8 => Self::UnmaskRelease,
            _ => return Err(Error::Malformed),
        })
    }

    /// Direction the object travels in.
    pub const fn direction(self) -> u8 {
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
    pub const fn message_type(self) -> u8 {
        match self {
            Self::EpochAdvert => MESSAGE_TYPE_R0,
            Self::ShareDeal | Self::ShareDeliveries => MESSAGE_TYPE_R1,
            Self::MaskedInput => MESSAGE_TYPE_R2,
            Self::SurvivorRoster | Self::RosterEchoes | Self::EchoRelay => MESSAGE_TYPE_R3,
            Self::UnmaskRelease => MESSAGE_TYPE_R4,
        }
    }
}

/// Number of frames an object of `len` bytes needs.
pub const fn fragment_count(len: usize) -> usize {
    len.div_ceil(FRAGMENT_BYTES)
}

/// Bytes on the air for an object of `len` bytes, frame overhead included.
pub const fn framed_len(len: usize) -> usize {
    len + fragment_count(len) * LINK_FRAME_OVERHEAD_BYTES
}

/// Sending half of a link. It owns the per-epoch sequence counter, which is
/// the only thing that keeps AEAD nonces unique.
///
/// The counter restarts with every epoch and is not persistent. A sensor
/// that loses it within an epoch must stay silent until the next one.
///
/// It is deliberately neither `Copy` nor `Clone`: a second copy would hand
/// out the same sequence numbers again.
#[derive(Debug)]
pub struct LinkSender {
    cluster: u8,
    source: u16,
    direction: u8,
    epoch: u32,
    next_sequence: u32,
}

impl LinkSender {
    /// `floor_epoch` is the highest epoch this sender may already have used.
    pub const fn new(cluster: u8, source: u16, direction: u8, floor_epoch: u32) -> Self {
        Self {
            cluster,
            source,
            direction,
            epoch: floor_epoch,
            next_sequence: 0,
        }
    }

    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Moves to a later epoch and restarts the sequence counter.
    pub fn start_epoch(&mut self, epoch: u32) -> Result<()> {
        if epoch <= self.epoch {
            return Err(Error::Replay);
        }
        self.epoch = epoch;
        self.next_sequence = 1;
        Ok(())
    }

    /// Seals fragment `index` of `object` into `frame` under a fresh
    /// sequence number. Calling it again for the same index is how a lost
    /// fragment is retransmitted.
    pub fn seal_fragment<K: ProtectedKeyStore>(
        &mut self,
        store: &mut K,
        key: KeyHandle,
        kind: ObjectKind,
        object: &[u8],
        index: usize,
        frame: &mut RadioFrame,
    ) -> Result<()> {
        if kind.direction() != self.direction || self.next_sequence == 0 {
            return Err(Error::InvalidState);
        }
        if object.is_empty() || object.len() > usize::from(u16::MAX) {
            return Err(Error::Capacity);
        }
        let start = index
            .checked_mul(FRAGMENT_BYTES)
            .filter(|start| *start < object.len())
            .ok_or(Error::Fragment)?;
        let bytes = &object[start..object.len().min(start + FRAGMENT_BYTES)];

        // The sequence number is spent whether or not sealing succeeds.
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).ok_or(Error::Capacity)?;
        let header = FrameHeader {
            version: FrameHeader::VERSION,
            message_type: kind.message_type(),
            cluster: self.cluster,
            source: self.source,
            epoch: self.epoch,
            sequence,
        };
        let encoded = header.encode();
        let mut plaintext = [0u8; FRAGMENT_HEADER_BYTES + FRAGMENT_BYTES];
        plaintext[0] = kind as u8;
        plaintext[1..3].copy_from_slice(&(start as u16).to_le_bytes());
        plaintext[3..5].copy_from_slice(&(object.len() as u16).to_le_bytes());
        plaintext[5..5 + bytes.len()].copy_from_slice(bytes);
        let mut out = [0u8; MAX_LINK_FRAME_BYTES];
        out[..FRAME_HEADER_BYTES].copy_from_slice(&encoded);
        let sealed = store.seal(
            key,
            &header.nonce(self.direction),
            &encoded,
            &plaintext[..FRAGMENT_HEADER_BYTES + bytes.len()],
            &mut out[FRAME_HEADER_BYTES..],
        )?;
        // The length comes from the key store; it is checked, not trusted.
        frame.set(
            out.get(..FRAME_HEADER_BYTES + sealed)
                .ok_or(Error::Capacity)?,
        )
    }
}

/// Receiving half of a link with a reassembly buffer of `N` bytes.
///
/// It accepts frames of the newest epoch it has authenticated and of no
/// older one. Within an epoch it reassembles one object at a time: a
/// fragment of a later kind abandons an unfinished earlier one, a fragment
/// of an earlier kind is dropped, and a completed object is reported once.
pub struct LinkReceiver<const N: usize> {
    cluster: u8,
    source: u16,
    direction: u8,
    epoch: u32,
    /// False until a frame of an epoch above the floor has been accepted.
    started: bool,
    window: ReplayWindow,
    buffer: ObjectBuffer<N>,
    kind: u8,
    delivered: bool,
}

impl<const N: usize> LinkReceiver<N> {
    /// `source` is the identifier the peer puts in its frame headers.
    /// `floor_epoch` is the last epoch already consumed, from monotonic
    /// storage: after a reset no frame of that epoch or an earlier one is
    /// accepted, because the replay window for it is gone.
    pub fn new(cluster: u8, source: u16, direction: u8, floor_epoch: u32) -> Self {
        Self {
            cluster,
            source,
            direction,
            epoch: floor_epoch,
            started: false,
            window: ReplayWindow::default(),
            buffer: ObjectBuffer::new(),
            kind: 0,
            delivered: false,
        }
    }

    /// Newest epoch a frame has been authenticated for.
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Authenticates one frame and adds its fragment to the object being
    /// reassembled. Returns the kind of an object this frame completed.
    pub fn accept<K: ProtectedKeyStore>(
        &mut self,
        store: &mut K,
        key: KeyHandle,
        frame: &[u8],
    ) -> Result<Option<ObjectKind>> {
        if frame.len() <= LINK_FRAME_OVERHEAD_BYTES || frame.len() > MAX_LINK_FRAME_BYTES {
            return Err(Error::Malformed);
        }
        let header = FrameHeader::decode(frame)?;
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
        let mut plaintext = [0u8; FRAGMENT_HEADER_BYTES + FRAGMENT_BYTES];
        let opened = store.open(
            key,
            &header.nonce(self.direction),
            &frame[..FRAME_HEADER_BYTES],
            &frame[FRAME_HEADER_BYTES..],
            &mut plaintext,
        )?;
        // Authenticated: only now may the frame change any state.
        self.window
            .commit(header.epoch, header.epoch, header.sequence)?;
        if !same_epoch {
            self.epoch = header.epoch;
            self.started = true;
            self.buffer.clear();
            self.kind = 0;
            self.delivered = false;
        }
        if opened <= FRAGMENT_HEADER_BYTES || opened > plaintext.len() {
            return Err(Error::Malformed);
        }
        let kind = ObjectKind::from_u8(plaintext[0])?;
        if kind.direction() != self.direction || kind.message_type() != header.message_type {
            return Err(Error::Malformed);
        }
        let offset = u16::from_le_bytes([plaintext[1], plaintext[2]]);
        let total = u16::from_le_bytes([plaintext[3], plaintext[4]]);
        let bytes = &plaintext[FRAGMENT_HEADER_BYTES..opened];

        if (kind as u8) < self.kind {
            return Ok(None);
        }
        if (kind as u8) > self.kind {
            self.buffer.begin_authenticated(kind as u8, total)?;
            self.kind = kind as u8;
            self.delivered = false;
        }
        if self.delivered {
            return Ok(None);
        }
        self.buffer.push(kind as u8, offset, total, bytes)?;
        if self.buffer.is_complete() {
            self.delivered = true;
            Ok(Some(kind))
        } else {
            Ok(None)
        }
    }

    /// The object most recently completed in this epoch.
    pub fn object(&self) -> Result<&[u8]> {
        if !self.delivered {
            return Err(Error::Incomplete);
        }
        self.buffer.finish()
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Test key store: an authenticated XOR stream built from Ascon-Hash256.
    /// It stands in for the link AEAD in the core's own tests; the host
    /// tests use Ascon-AEAD128 through the same trait.
    pub struct TestStore {
        pub keys: [[u8; 16]; 4],
    }

    impl TestStore {
        pub fn new() -> Self {
            Self {
                keys: [[1; 16], [2; 16], [3; 16], [4; 16]],
            }
        }

        fn stream(&self, key: KeyHandle, nonce: &[u8; 16], block: u8) -> [u8; 32] {
            crate::hash(&[b"stream", &self.keys[usize::from(key)], nonce, &[block]])
        }

        fn tag(&self, key: KeyHandle, nonce: &[u8; 16], aad: &[u8], data: &[u8]) -> [u8; 16] {
            let full = crate::hash(&[
                b"tag",
                &self.keys[usize::from(key)],
                nonce,
                &(aad.len() as u32).to_le_bytes(),
                aad,
                data,
            ]);
            full[..16].try_into().unwrap()
        }

        fn xor(&self, key: KeyHandle, nonce: &[u8; 16], data: &mut [u8]) {
            for (block, chunk) in data.chunks_mut(32).enumerate() {
                let stream = self.stream(key, nonce, block as u8);
                for (byte, pad) in chunk.iter_mut().zip(stream) {
                    *byte ^= pad;
                }
            }
        }
    }

    impl ProtectedKeyStore for TestStore {
        fn seal(
            &mut self,
            key: KeyHandle,
            nonce: &[u8; 16],
            aad: &[u8],
            plaintext: &[u8],
            output: &mut [u8],
        ) -> Result<usize> {
            let len = plaintext.len();
            let output = output.get_mut(..len + 16).ok_or(Error::Capacity)?;
            output[..len].copy_from_slice(plaintext);
            self.xor(key, nonce, &mut output[..len]);
            let tag = self.tag(key, nonce, aad, &output[..len]);
            output[len..].copy_from_slice(&tag);
            Ok(len + 16)
        }

        fn open(
            &mut self,
            key: KeyHandle,
            nonce: &[u8; 16],
            aad: &[u8],
            ciphertext: &[u8],
            output: &mut [u8],
        ) -> Result<usize> {
            let len = ciphertext
                .len()
                .checked_sub(16)
                .ok_or(Error::Authentication)?;
            if self.tag(key, nonce, aad, &ciphertext[..len]) != ciphertext[len..] {
                return Err(Error::Authentication);
            }
            let output = output.get_mut(..len).ok_or(Error::Capacity)?;
            output.copy_from_slice(&ciphertext[..len]);
            self.xor(key, nonce, output);
            Ok(len)
        }

        fn erase(&mut self, key: KeyHandle) -> Result<()> {
            self.keys[usize::from(key)] = [0; 16];
            Ok(())
        }

        fn is_erased(&self, key: KeyHandle) -> Result<bool> {
            Ok(self.keys[usize::from(key)] == [0; 16])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::TestStore;
    use super::*;

    const KEY: KeyHandle = 1;
    const GATEWAY: u16 = 100;

    fn object(len: usize) -> [u8; 400] {
        let mut out = [0u8; 400];
        for (index, byte) in out[..len].iter_mut().enumerate() {
            *byte = (index * 13 + 5) as u8;
        }
        out
    }

    fn sender(epoch: u32) -> LinkSender {
        let mut sender = LinkSender::new(1, GATEWAY, DOWNLINK, 0);
        sender.start_epoch(epoch).unwrap();
        sender
    }

    fn seal(
        store: &mut TestStore,
        sender: &mut LinkSender,
        kind: ObjectKind,
        object: &[u8],
        index: usize,
    ) -> RadioFrame {
        let mut frame = RadioFrame::default();
        sender
            .seal_fragment(store, KEY, kind, object, index, &mut frame)
            .unwrap();
        frame
    }

    #[test]
    fn frame_sizes_and_kinds_follow_the_wire_format() {
        assert_eq!(LINK_FRAME_OVERHEAD_BYTES, 33);
        assert_eq!(MAX_LINK_FRAME_BYTES, 97);
        const { assert!(MAX_LINK_FRAME_BYTES <= crate::RADIO_FRAME_BYTES) };
        assert_eq!(fragment_count(5_723), 90);
        assert_eq!(framed_len(5_723), 5_723 + 90 * 33);
        assert_eq!(framed_len(49), 82);
        for value in 1..=8u8 {
            let kind = ObjectKind::from_u8(value).unwrap();
            assert_eq!(kind as u8, value);
            // Odd kinds go down, even kinds go up.
            assert_eq!(kind.direction(), value % 2);
        }
        assert_eq!(ObjectKind::from_u8(0), Err(Error::Malformed));
        assert_eq!(ObjectKind::from_u8(9), Err(Error::Malformed));
        assert_eq!(ObjectKind::UnmaskRelease.message_type(), MESSAGE_TYPE_R4);
    }

    #[test]
    fn object_is_reassembled_out_of_order_and_reported_once() {
        let mut store = TestStore::new();
        let mut tx = sender(3);
        let mut rx = LinkReceiver::<512>::new(1, GATEWAY, DOWNLINK, 2);
        let object = object(300);
        let object = &object[..300];
        assert_eq!(rx.object(), Err(Error::Incomplete));
        let frames: [RadioFrame; 5] = core::array::from_fn(|i| {
            seal(&mut store, &mut tx, ObjectKind::ShareDeliveries, object, i)
        });
        assert_eq!(frames[0].as_slice().len(), MAX_LINK_FRAME_BYTES);
        assert_eq!(frames[4].as_slice().len(), 33 + 300 - 256);
        for index in [3usize, 0, 4, 1] {
            assert_eq!(
                rx.accept(&mut store, KEY, frames[index].as_slice()),
                Ok(None)
            );
        }
        assert_eq!(
            rx.accept(&mut store, KEY, frames[2].as_slice()),
            Ok(Some(ObjectKind::ShareDeliveries))
        );
        assert_eq!(rx.object().unwrap(), object);
        assert_eq!(rx.epoch(), 3);
        // A replayed frame is refused; a retransmission under a new
        // sequence number is accepted and changes nothing.
        assert_eq!(
            rx.accept(&mut store, KEY, frames[2].as_slice()),
            Err(Error::Replay)
        );
        let again = seal(&mut store, &mut tx, ObjectKind::ShareDeliveries, object, 2);
        assert_eq!(rx.accept(&mut store, KEY, again.as_slice()), Ok(None));
        assert_eq!(rx.object().unwrap(), object);
    }

    #[test]
    fn lost_fragment_is_retransmitted_under_a_fresh_sequence_number() {
        let mut store = TestStore::new();
        let mut tx = sender(1);
        let mut rx = LinkReceiver::<512>::new(1, GATEWAY, DOWNLINK, 0);
        let object = object(200);
        let object = &object[..200];
        let frames: [RadioFrame; 4] = core::array::from_fn(|i| {
            seal(&mut store, &mut tx, ObjectKind::SurvivorRoster, object, i)
        });
        for index in [0usize, 2, 3] {
            assert_eq!(
                rx.accept(&mut store, KEY, frames[index].as_slice()),
                Ok(None)
            );
        }
        let retry = seal(&mut store, &mut tx, ObjectKind::SurvivorRoster, object, 1);
        assert_ne!(retry.as_slice()[8..12], frames[1].as_slice()[8..12]);
        assert_eq!(
            rx.accept(&mut store, KEY, retry.as_slice()),
            Ok(Some(ObjectKind::SurvivorRoster))
        );
        assert_eq!(rx.object().unwrap(), object);
    }

    #[test]
    fn tampering_wrong_key_and_wrong_link_fail_before_any_state_changes() {
        let mut store = TestStore::new();
        let mut tx = sender(1);
        let mut rx = LinkReceiver::<512>::new(1, GATEWAY, DOWNLINK, 0);
        let object = object(40);
        let object = &object[..40];
        let frame = seal(&mut store, &mut tx, ObjectKind::EpochAdvert, object, 0);
        for index in [0usize, 5, 9, 14, 20, 72] {
            let mut tampered = [0u8; MAX_LINK_FRAME_BYTES];
            let len = frame.as_slice().len();
            tampered[..len].copy_from_slice(frame.as_slice());
            tampered[index] ^= 0x10;
            assert!(
                rx.accept(&mut store, KEY, &tampered[..len]).is_err(),
                "byte {index}"
            );
        }
        assert_eq!(
            rx.accept(&mut store, 2, frame.as_slice()),
            Err(Error::Authentication)
        );
        let mut other = LinkReceiver::<512>::new(1, 7, DOWNLINK, 0);
        assert_eq!(
            other.accept(&mut store, KEY, frame.as_slice()),
            Err(Error::Authentication)
        );
        let mut uplink = LinkReceiver::<512>::new(1, GATEWAY, UPLINK, 0);
        assert_eq!(
            uplink.accept(&mut store, KEY, frame.as_slice()),
            Err(Error::Authentication)
        );
        assert_eq!(
            rx.accept(&mut store, KEY, &frame.as_slice()[..33]),
            Err(Error::Malformed)
        );
        // None of the failures consumed the sequence number or the epoch.
        assert_eq!(rx.epoch(), 0);
        assert_eq!(
            rx.accept(&mut store, KEY, frame.as_slice()),
            Ok(Some(ObjectKind::EpochAdvert))
        );
    }

    #[test]
    fn epochs_only_move_forward_and_a_reset_does_not_reopen_one() {
        let mut store = TestStore::new();
        let object = object(10);
        let object = &object[..10];
        let mut tx = sender(4);
        let old = seal(&mut store, &mut tx, ObjectKind::EpochAdvert, object, 0);
        tx.start_epoch(5).unwrap();
        let new = seal(&mut store, &mut tx, ObjectKind::EpochAdvert, object, 0);
        assert_eq!(tx.start_epoch(5), Err(Error::Replay));

        let mut rx = LinkReceiver::<64>::new(1, GATEWAY, DOWNLINK, 3);
        assert_eq!(
            rx.accept(&mut store, KEY, new.as_slice()),
            Ok(Some(ObjectKind::EpochAdvert))
        );
        assert_eq!(
            rx.accept(&mut store, KEY, old.as_slice()),
            Err(Error::Replay)
        );
        assert_eq!(rx.epoch(), 5);

        // After a reset the floor is the consumed epoch: its frames are
        // refused even though the replay window is empty again.
        let mut restarted = LinkReceiver::<64>::new(1, GATEWAY, DOWNLINK, 5);
        assert_eq!(
            restarted.accept(&mut store, KEY, new.as_slice()),
            Err(Error::Replay)
        );
    }

    #[test]
    fn kinds_advance_in_round_order_within_an_epoch() {
        let mut store = TestStore::new();
        let mut tx = sender(1);
        let mut rx = LinkReceiver::<512>::new(1, GATEWAY, DOWNLINK, 0);
        let first = object(100);
        let advert = seal(
            &mut store,
            &mut tx,
            ObjectKind::EpochAdvert,
            &first[..10],
            0,
        );
        let deliveries_0 = seal(
            &mut store,
            &mut tx,
            ObjectKind::ShareDeliveries,
            &first[..100],
            0,
        );
        let deliveries_1 = seal(
            &mut store,
            &mut tx,
            ObjectKind::ShareDeliveries,
            &first[..100],
            1,
        );
        let roster = seal(
            &mut store,
            &mut tx,
            ObjectKind::SurvivorRoster,
            &first[..30],
            0,
        );
        let late_advert = seal(
            &mut store,
            &mut tx,
            ObjectKind::EpochAdvert,
            &first[..10],
            0,
        );

        assert_eq!(
            rx.accept(&mut store, KEY, advert.as_slice()),
            Ok(Some(ObjectKind::EpochAdvert))
        );
        assert_eq!(
            rx.accept(&mut store, KEY, deliveries_0.as_slice()),
            Ok(None)
        );
        // The roster arrives while the deliveries are incomplete: the
        // unfinished object is abandoned and cannot be resumed.
        assert_eq!(
            rx.accept(&mut store, KEY, roster.as_slice()),
            Ok(Some(ObjectKind::SurvivorRoster))
        );
        assert_eq!(
            rx.accept(&mut store, KEY, deliveries_1.as_slice()),
            Ok(None)
        );
        assert_eq!(rx.accept(&mut store, KEY, late_advert.as_slice()), Ok(None));
        assert_eq!(rx.object().unwrap(), &first[..30]);
    }

    #[test]
    fn sender_refuses_the_wrong_direction_an_unstarted_epoch_and_bad_indices() {
        let mut store = TestStore::new();
        let mut frame = RadioFrame::default();
        let mut idle = LinkSender::new(1, 7, UPLINK, 0);
        assert_eq!(
            idle.seal_fragment(
                &mut store,
                KEY,
                ObjectKind::ShareDeal,
                &[1; 10],
                0,
                &mut frame
            ),
            Err(Error::InvalidState)
        );
        idle.start_epoch(1).unwrap();
        assert_eq!(
            idle.seal_fragment(
                &mut store,
                KEY,
                ObjectKind::EpochAdvert,
                &[1; 10],
                0,
                &mut frame
            ),
            Err(Error::InvalidState)
        );
        assert_eq!(
            idle.seal_fragment(
                &mut store,
                KEY,
                ObjectKind::ShareDeal,
                &[1; 10],
                1,
                &mut frame
            ),
            Err(Error::Fragment)
        );
        assert_eq!(
            idle.seal_fragment(&mut store, KEY, ObjectKind::ShareDeal, &[], 0, &mut frame),
            Err(Error::Capacity)
        );
        idle.seal_fragment(
            &mut store,
            KEY,
            ObjectKind::ShareDeal,
            &[1; 10],
            0,
            &mut frame,
        )
        .unwrap();
        // An object larger than the receiver's buffer is refused there.
        let mut rx = LinkReceiver::<64>::new(1, 7, UPLINK, 0);
        let big = [7u8; 100];
        idle.seal_fragment(
            &mut store,
            KEY,
            ObjectKind::MaskedInput,
            &big,
            0,
            &mut frame,
        )
        .unwrap();
        assert_eq!(
            rx.accept(&mut store, KEY, frame.as_slice()),
            Err(Error::Capacity)
        );
    }
}
