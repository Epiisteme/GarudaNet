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

#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    epoch: Option<Epoch>,
    highest: u32,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn accept(
        &mut self,
        current_epoch: Epoch,
        received_epoch: Epoch,
        sequence: u32,
    ) -> Result<()> {
        if received_epoch > current_epoch || current_epoch.saturating_sub(received_epoch) > 1 {
            return Err(Error::Replay);
        }
        if self.epoch != Some(received_epoch) {
            self.epoch = Some(received_epoch);
            self.highest = sequence;
            self.bitmap = 1;
            return Ok(());
        }
        if sequence > self.highest {
            let shift = sequence - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = sequence;
            return Ok(());
        }
        let age = self.highest - sequence;
        if age >= 64 || self.bitmap & (1_u64 << age) != 0 {
            return Err(Error::Replay);
        }
        self.bitmap |= 1_u64 << age;
        Ok(())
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
}
