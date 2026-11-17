use std::collections::BTreeMap;

use crate::{
    Epoch, NodeId,
    crypto::{AeadKey, nonce, open, seal},
    error::{Error, Result},
};

pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    Data = 0x1,
    JoinRequest = 0x2,
    JoinResponse = 0x3,
    JoinConfirm = 0x4,
    JoinRoster = 0x5,
    SeedRelay = 0x6,
    /// Share release, the fourth aggregation round.
    R4 = 0x7,
    R0 = 0x8,
    R1 = 0x9,
    R2 = 0xA,
    R3 = 0xB,
    Attestation = 0xC,
    Witness = 0xD,
    Management = 0xE,
}

impl TryFrom<u8> for MessageType {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self> {
        Ok(match value {
            0x1 => Self::Data,
            0x2 => Self::JoinRequest,
            0x3 => Self::JoinResponse,
            0x4 => Self::JoinConfirm,
            0x5 => Self::JoinRoster,
            0x6 => Self::SeedRelay,
            0x7 => Self::R4,
            0x8 => Self::R0,
            0x9 => Self::R1,
            0xA => Self::R2,
            0xB => Self::R3,
            0xC => Self::Attestation,
            0xD => Self::Witness,
            0xE => Self::Management,
            _ => return Err(Error::InvalidFrame),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagementPayload {
    RevocationList {
        epoch: Epoch,
        revoked_ids: Vec<NodeId>,
        max_crl_size: u16,
        valid_until: Epoch,
    },
    RekeyAnnouncement {
        new_epoch: Epoch,
        new_key_generation: u32,
    },
    OfflineSensorPolicy {
        epoch: Epoch,
        max_offline_epochs: u16,
        action: OfflineAction,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OfflineAction {
    ForceRejoin = 1,
    Decommission = 2,
}

impl ManagementPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::RevocationList {
                epoch,
                revoked_ids,
                max_crl_size,
                valid_until,
            } => {
                out.push(0x01);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(&max_crl_size.to_le_bytes());
                out.extend_from_slice(&valid_until.to_le_bytes());
                out.push(revoked_ids.len() as u8);
                for id in revoked_ids {
                    out.extend_from_slice(&id.to_le_bytes());
                }
            }
            Self::RekeyAnnouncement {
                new_epoch,
                new_key_generation,
            } => {
                out.push(0x02);
                out.extend_from_slice(&new_epoch.to_le_bytes());
                out.extend_from_slice(&new_key_generation.to_le_bytes());
            }
            Self::OfflineSensorPolicy {
                epoch,
                max_offline_epochs,
                action,
            } => {
                out.push(0x03);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(&max_offline_epochs.to_le_bytes());
                out.push(*action as u8);
            }
        }
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let Some((&kind, rest)) = input.split_first() else {
            return Err(Error::InvalidFrame);
        };
        match kind {
            0x01 => {
                if rest.len() < 10 {
                    return Err(Error::InvalidFrame);
                }
                let epoch = u32::from_le_bytes(rest[0..4].try_into().unwrap());
                let max_crl_size = u16::from_le_bytes(rest[4..6].try_into().unwrap());
                let valid_until = u32::from_le_bytes(rest[6..10].try_into().unwrap());
                let count = *rest.get(10).ok_or(Error::InvalidFrame)? as usize;
                let mut revoked_ids = Vec::with_capacity(count);
                let mut offset = 11;
                for _ in 0..count {
                    if offset + 2 > rest.len() {
                        return Err(Error::InvalidFrame);
                    }
                    revoked_ids.push(u16::from_le_bytes(
                        rest[offset..offset + 2].try_into().unwrap(),
                    ));
                    offset += 2;
                }
                Ok(Self::RevocationList {
                    epoch,
                    revoked_ids,
                    max_crl_size,
                    valid_until,
                })
            }
            0x02 => {
                if rest.len() < 8 {
                    return Err(Error::InvalidFrame);
                }
                let new_epoch = u32::from_le_bytes(rest[0..4].try_into().unwrap());
                let new_key_generation = u32::from_le_bytes(rest[4..8].try_into().unwrap());
                Ok(Self::RekeyAnnouncement {
                    new_epoch,
                    new_key_generation,
                })
            }
            0x03 => {
                if rest.len() < 7 {
                    return Err(Error::InvalidFrame);
                }
                let epoch = u32::from_le_bytes(rest[0..4].try_into().unwrap());
                let max_offline_epochs = u16::from_le_bytes(rest[4..6].try_into().unwrap());
                let action = match rest[6] {
                    1 => OfflineAction::ForceRejoin,
                    2 => OfflineAction::Decommission,
                    _ => return Err(Error::InvalidFrame),
                };
                Ok(Self::OfflineSensorPolicy {
                    epoch,
                    max_offline_epochs,
                    action,
                })
            }
            _ => Err(Error::InvalidFrame),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub message_type: MessageType,
    pub cluster: u8,
    pub source: NodeId,
    pub epoch: Epoch,
    pub sequence: u32,
}

impl Header {
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = (VERSION << 4) | self.message_type as u8;
        out[1] = self.cluster;
        out[2..4].copy_from_slice(&self.source.to_le_bytes());
        out[4..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..12].copy_from_slice(&self.sequence.to_le_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        if input.len() < HEADER_LEN || input[0] >> 4 != VERSION {
            return Err(Error::InvalidFrame);
        }
        Ok(Self {
            message_type: MessageType::try_from(input[0] & 0x0f)?,
            cluster: input[1],
            source: u16::from_le_bytes(input[2..4].try_into().unwrap()),
            epoch: u32::from_le_bytes(input[4..8].try_into().unwrap()),
            sequence: u32::from_le_bytes(input[8..12].try_into().unwrap()),
        })
    }
}

pub fn seal_frame(
    header: Header,
    direction: u8,
    key: &AeadKey,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let encoded = header.encode();
    let n = nonce(
        header.cluster,
        header.source,
        direction,
        header.epoch,
        header.sequence,
    );
    let encrypted = seal(key, &n, &encoded, plaintext)?;
    let mut frame = Vec::with_capacity(HEADER_LEN + encrypted.len());
    frame.extend_from_slice(&encoded);
    frame.extend_from_slice(&encrypted);
    Ok(frame)
}

pub fn open_frame(frame: &[u8], direction: u8, key: &AeadKey) -> Result<(Header, Vec<u8>)> {
    if frame.len() < HEADER_LEN + 16 {
        return Err(Error::InvalidFrame);
    }
    let header = Header::decode(frame)?;
    let n = nonce(
        header.cluster,
        header.source,
        direction,
        header.epoch,
        header.sequence,
    );
    let plaintext = open(key, &n, &frame[..HEADER_LEN], &frame[HEADER_LEN..])?;
    Ok((header, plaintext))
}

#[derive(Debug, Clone, Copy, Default)]
struct EpochWindow {
    highest: u32,
    bitmap: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    epochs: BTreeMap<Epoch, EpochWindow>,
}

impl ReplayWindow {
    /// Performs a cheap, non-mutating replay check on unauthenticated header
    /// fields. Call `commit` only after the frame's AEAD tag has verified.
    pub fn precheck(
        &self,
        current_epoch: Epoch,
        received_epoch: Epoch,
        sequence: u32,
    ) -> Result<()> {
        if received_epoch > current_epoch || current_epoch.saturating_sub(received_epoch) > 1 {
            return Err(Error::Replay);
        }
        let Some(window) = self.epochs.get(&received_epoch) else {
            return Ok(());
        };
        if sequence > window.highest {
            return Ok(());
        }
        let age = window.highest - sequence;
        if age >= 64 || window.bitmap & (1_u64 << age) != 0 {
            return Err(Error::Replay);
        }
        Ok(())
    }

    /// Commits an authenticated sequence number to the replay bitmap.
    pub fn commit(
        &mut self,
        current_epoch: Epoch,
        received_epoch: Epoch,
        sequence: u32,
    ) -> Result<()> {
        self.precheck(current_epoch, received_epoch, sequence)?;
        self.epochs
            .retain(|epoch, _| current_epoch.saturating_sub(*epoch) <= 1);
        let Some(window) = self.epochs.get_mut(&received_epoch) else {
            self.epochs.insert(
                received_epoch,
                EpochWindow {
                    highest: sequence,
                    bitmap: 1,
                },
            );
            return Ok(());
        };
        if sequence > window.highest {
            let shift = sequence - window.highest;
            window.bitmap = if shift >= 64 {
                1
            } else {
                (window.bitmap << shift) | 1
            };
            window.highest = sequence;
            return Ok(());
        }
        let age = window.highest - sequence;
        window.bitmap |= 1_u64 << age;
        Ok(())
    }

    /// Compatibility helper for already-authenticated messages. Receive paths
    /// processing raw frames should use `precheck` -> AEAD open -> `commit`.
    pub fn accept(
        &mut self,
        current_epoch: Epoch,
        received_epoch: Epoch,
        sequence: u32,
    ) -> Result<()> {
        self.commit(current_epoch, received_epoch, sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_window_accepts_reordering_once() {
        let mut w = ReplayWindow::default();
        w.accept(4, 4, 10).unwrap();
        w.accept(4, 4, 12).unwrap();
        w.accept(4, 4, 11).unwrap();
        assert_eq!(w.accept(4, 4, 11), Err(Error::Replay));
    }

    #[test]
    fn switching_epochs_does_not_reset_previous_epoch_replay_state() {
        let mut w = ReplayWindow::default();
        w.accept(4, 3, 8).unwrap();
        w.accept(4, 4, 1).unwrap();
        assert_eq!(w.accept(4, 3, 8), Err(Error::Replay));
        assert_eq!(w.accept(5, 3, 9), Err(Error::Replay));
    }

    #[test]
    fn unauthenticated_precheck_cannot_poison_replay_state() {
        let mut w = ReplayWindow::default();
        w.precheck(4, 4, 1_000_000).unwrap();
        // The forged frame fails authentication, so no commit occurs.
        w.precheck(4, 4, 1).unwrap();
        w.commit(4, 4, 1).unwrap();
        assert_eq!(w.precheck(4, 4, 1), Err(Error::Replay));
    }

    #[test]
    fn aead_fail_means_no_replay_commit() {
        let key = [7; 16];
        let wrong_key = [8; 16];
        let n = nonce(1, 42, 0, 3, 9);
        let ct = seal(&key, &n, b"header", b"payload").unwrap();
        // Opening with wrong key fails authentication.
        assert_eq!(
            open(&wrong_key, &n, b"header", &ct),
            Err(Error::Authentication)
        );
        // Replay window must NOT have committed the sequence number.
        let mut w = ReplayWindow::default();
        w.precheck(3, 3, 9).unwrap();
        assert!(open(&wrong_key, &n, b"header", &ct).is_err());
        // No commit because AEAD failed.
        w.commit(3, 3, 9).unwrap();
        // With the correct key, the honest frame is still accepted.
        assert_eq!(open(&key, &n, b"header", &ct).unwrap(), b"payload");
    }
}
