#![no_main]

//! The framed link of the aggregation rounds: the host receiver and the
//! embedded core's receiver, checked against each other.
//!
//! The input is first offered to both receivers as a raw frame and to the
//! decoders of the round objects. It is then read as a script that seals
//! genuine fragments, corrupts some, repeats some, and moves on to later
//! kinds and epochs. After every frame the two receivers must agree on
//! what happened, an object may only complete with the bytes that were
//! sent, and nothing may panic.

use std::collections::BTreeMap;

use garudanet::{
    aggregation::{EpochContext, Submission},
    crypto::{AeadKey, open, seal, xof},
    error::Error as HostError,
    protocol::SignedSurvivorRoster,
    rounds::{decode_echoes, decode_share_deliveries, encode_echoes, encode_share_deliveries},
    transport::{DOWNLINK, ObjectKind, ObjectReceiver, ObjectSender, UPLINK, fragment_count},
};
use garudanet_core::{KeyHandle, LinkReceiver, LinkSender, ProtectedKeyStore, RadioFrame};
use libfuzzer_sys::fuzz_target;

const KEY: AeadKey = [0x3c; 16];
const HANDLE: KeyHandle = 1;
const CAPACITY: usize = 2_048;

struct Store;

impl ProtectedKeyStore for Store {
    fn seal(
        &mut self,
        _key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> garudanet_core::Result<usize> {
        let sealed =
            seal(&KEY, nonce, aad, plaintext).map_err(|_| garudanet_core::Error::Authentication)?;
        output
            .get_mut(..sealed.len())
            .ok_or(garudanet_core::Error::Capacity)?
            .copy_from_slice(&sealed);
        Ok(sealed.len())
    }

    fn open(
        &mut self,
        _key: KeyHandle,
        nonce: &[u8; 16],
        aad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> garudanet_core::Result<usize> {
        let opened = open(&KEY, nonce, aad, ciphertext)
            .map_err(|_| garudanet_core::Error::Authentication)?;
        output
            .get_mut(..opened.len())
            .ok_or(garudanet_core::Error::Capacity)?
            .copy_from_slice(&opened);
        Ok(opened.len())
    }

    fn erase(&mut self, _key: KeyHandle) -> garudanet_core::Result<()> {
        Ok(())
    }

    fn is_erased(&self, _key: KeyHandle) -> garudanet_core::Result<bool> {
        Ok(false)
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Pending,
    Complete(u8, Vec<u8>),
    Replay,
    Refused,
}

struct Pair {
    host: ObjectReceiver,
    core: LinkReceiver<CAPACITY>,
}

impl Pair {
    fn accept(&mut self, frame: &[u8]) -> Outcome {
        let host = match self.host.accept(&KEY, frame) {
            Ok(None) => Outcome::Pending,
            Ok(Some((kind, object))) => Outcome::Complete(kind as u8, object),
            Err(HostError::Replay) => Outcome::Replay,
            Err(_) => Outcome::Refused,
        };
        let core = match self.core.accept(&mut Store, HANDLE, frame) {
            Ok(None) => Outcome::Pending,
            Ok(Some(kind)) => Outcome::Complete(
                kind as u8,
                self.core.object().expect("completed object").to_vec(),
            ),
            Err(garudanet_core::Error::Replay) => Outcome::Replay,
            Err(_) => Outcome::Refused,
        };
        assert_eq!(host, core);
        assert_eq!(self.host.epoch(), self.core.epoch());
        host
    }
}

fn decoders(data: &[u8]) {
    if let Ok((participants, deliveries)) = decode_share_deliveries(data) {
        assert_eq!(
            encode_share_deliveries(&participants, &deliveries).expect("bundle re-encodes"),
            data
        );
    }
    if let Ok(echoes) = decode_echoes(data) {
        assert_eq!(encode_echoes(&echoes), data);
    }
    if let Ok(signed) = SignedSurvivorRoster::decode(data) {
        assert_eq!(signed.encode().expect("signed roster re-encodes"), data);
    }
    if let Ok(submission) = Submission::decode(7, data) {
        assert_eq!(submission.encode().expect("input re-encodes"), data);
    }
    if let Ok(context) = EpochContext::decode(data) {
        assert_eq!(context.encode().as_slice(), data);
        assert_eq!(
            garudanet_core::EpochContext::decode(data)
                .expect("core decodes what the host decodes")
                .encode(),
            context.encode()
        );
    } else {
        assert!(garudanet_core::EpochContext::decode(data).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    decoders(data);
    let Some((&selector, script)) = data.split_first() else {
        return;
    };
    let downlink = selector & 1 == 1;
    let (direction, source) = if downlink { (DOWNLINK, 100) } else { (UPLINK, 9) };
    let mut pair = Pair {
        host: ObjectReceiver::new(1, source, direction, 0, CAPACITY),
        core: LinkReceiver::new(1, source, direction, 0),
    };
    // Arbitrary bytes are never a valid frame under an unknown key stream.
    assert!(matches!(pair.accept(data), Outcome::Refused | Outcome::Replay));

    // Kinds of this direction, in round order.
    let kinds: [ObjectKind; 4] = if downlink {
        [
            ObjectKind::EpochAdvert,
            ObjectKind::ShareDeliveries,
            ObjectKind::SurvivorRoster,
            ObjectKind::EchoRelay,
        ]
    } else {
        [
            ObjectKind::ShareDeal,
            ObjectKind::MaskedInput,
            ObjectKind::RosterEchoes,
            ObjectKind::UnmaskRelease,
        ]
    };
    // The host seals for even selectors, the core for odd ones.
    let core_sends = selector & 2 == 2;
    let mut host_tx = ObjectSender::new(1, source, direction, 0);
    let mut core_tx = LinkSender::new(1, source, direction, 0);
    let mut epoch = 1u32;
    host_tx.start_epoch(epoch).expect("first epoch");
    core_tx.start_epoch(epoch).expect("first epoch");
    let mut kind_index = 0usize;
    // The object of each (epoch, kind) is fixed, as the protocol requires.
    let object_for = |epoch: u32, kind: ObjectKind, shape: u8| -> Vec<u8> {
        let len = 1 + (usize::from(shape) * 37 + epoch as usize * 101 + kind as usize * 211) % 900;
        let mut object = vec![0u8; len];
        xof(&[b"fuzz-object", &epoch.to_le_bytes(), &[kind as u8]], &mut object);
        object
    };
    let shape = selector >> 2;
    let mut sent: BTreeMap<(u32, u8), Vec<u8>> = BTreeMap::new();
    let mut history: Vec<Vec<u8>> = Vec::new();
    let mut completed: BTreeMap<(u32, u8), usize> = BTreeMap::new();

    for op in script.chunks_exact(4).take(256) {
        let kind = kinds[kind_index];
        let object = object_for(epoch, kind, shape);
        let frame = match op[0] % 5 {
            0 | 1 => {
                let index = usize::from(op[1]) % fragment_count(object.len());
                let mut frame = if core_sends {
                    let mut radio = RadioFrame::default();
                    let core_kind =
                        garudanet_core::ObjectKind::from_u8(kind as u8).expect("known kind");
                    core_tx
                        .seal_fragment(&mut Store, HANDLE, core_kind, &object, index, &mut radio)
                        .expect("core seals");
                    radio.as_slice().to_vec()
                } else {
                    host_tx
                        .seal_fragment(&KEY, kind, &object, index)
                        .expect("host seals")
                };
                sent.insert((epoch, kind as u8), object.clone());
                if op[0] % 5 == 1 {
                    // Corrupted in transit: never accepted.
                    let at = usize::from(op[2]) % frame.len();
                    frame[at] ^= op[3] | 1;
                    assert!(matches!(
                        pair.accept(&frame),
                        Outcome::Refused | Outcome::Replay
                    ));
                    continue;
                }
                history.push(frame.clone());
                frame
            }
            2 if !history.is_empty() => history[usize::from(op[1]) % history.len()].clone(),
            3 => {
                kind_index = (kind_index + 1).min(kinds.len() - 1);
                continue;
            }
            4 if epoch < 6 => {
                epoch += 1;
                host_tx.start_epoch(epoch).expect("later epoch");
                core_tx.start_epoch(epoch).expect("later epoch");
                kind_index = 0;
                continue;
            }
            _ => continue,
        };
        if let Outcome::Complete(kind_byte, bytes) = pair.accept(&frame) {
            // Only what was sent can complete, in the newest epoch, once.
            let key = (pair.host.epoch(), kind_byte);
            assert_eq!(sent.get(&key), Some(&bytes));
            let count = completed.entry(key).or_default();
            *count += 1;
            assert_eq!(*count, 1);
        }
    }
});
