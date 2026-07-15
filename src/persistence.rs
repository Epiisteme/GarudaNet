use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use crate::{
    Epoch,
    error::{Error, Result},
};

const MAGIC: &[u8; 4] = b"GNET";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    RosterCommitted = 1,
    AttestationCommitted = 2,
    EpochFailed = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub kind: RecordKind,
    pub epoch: Epoch,
    pub payload: Vec<u8>,
}

pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn open(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn append(&self, record: &Record) -> Result<()> {
        let mut body = Vec::with_capacity(9 + record.payload.len());
        body.push(record.kind as u8);
        body.extend_from_slice(&record.epoch.to_le_bytes());
        body.extend_from_slice(&(record.payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&record.payload);
        let checksum = crc32fast::hash(&body);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| Error::Persistence)?;
        file.write_all(MAGIC)
            .and_then(|_| file.write_all(&body))
            .and_then(|_| file.write_all(&checksum.to_le_bytes()))
            .and_then(|_| file.sync_data())
            .map_err(|_| Error::Persistence)
    }

    pub fn recover(&self) -> Result<Vec<Record>> {
        let mut bytes = Vec::new();
        match File::open(&self.path) {
            Ok(mut file) => file
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Persistence)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(Error::Persistence),
        };
        let mut records = Vec::new();
        let mut cursor = 0usize;
        while cursor + 17 <= bytes.len() {
            if &bytes[cursor..cursor + 4] != MAGIC {
                break;
            }
            let start = cursor + 4;
            let length =
                u32::from_le_bytes(bytes[start + 5..start + 9].try_into().unwrap()) as usize;
            let end = start + 9 + length;
            if end + 4 > bytes.len() {
                break;
            } // ignore torn tail
            let stored = u32::from_le_bytes(bytes[end..end + 4].try_into().unwrap());
            if crc32fast::hash(&bytes[start..end]) != stored {
                break;
            }
            let kind = match bytes[start] {
                1 => RecordKind::RosterCommitted,
                2 => RecordKind::AttestationCommitted,
                3 => RecordKind::EpochFailed,
                _ => break,
            };
            records.push(Record {
                kind,
                epoch: u32::from_le_bytes(bytes[start + 1..start + 5].try_into().unwrap()),
                payload: bytes[start + 9..end].to_vec(),
            });
            cursor = end + 4;
        }
        Ok(records)
    }
}
