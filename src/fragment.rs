use std::collections::BTreeMap;

use crate::{
    Digest,
    crypto::hash,
    error::{Error, Result},
};

pub const FRAGMENT_SIZE: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    pub object_id: u8,
    pub offset: u16,
    pub total: u16,
    pub bytes: Vec<u8>,
}

pub fn fragment(object_id: u8, object: &[u8]) -> Result<(Digest, Vec<Fragment>)> {
    if object.len() > u16::MAX as usize {
        return Err(Error::InvalidFrame);
    }
    let checksum = hash(&[b"fragment-object", object]);
    let fragments = object
        .chunks(FRAGMENT_SIZE)
        .enumerate()
        .map(|(index, bytes)| Fragment {
            object_id,
            offset: (index * FRAGMENT_SIZE) as u16,
            total: object.len() as u16,
            bytes: bytes.to_vec(),
        })
        .collect();
    Ok((checksum, fragments))
}

#[derive(Debug, Clone)]
pub struct Reassembler {
    object_id: u8,
    total: u16,
    expected_checksum: Digest,
    chunks: BTreeMap<u16, Vec<u8>>,
}

impl Reassembler {
    pub fn new(object_id: u8, total: u16, expected_checksum: Digest) -> Self {
        Self {
            object_id,
            total,
            expected_checksum,
            chunks: BTreeMap::new(),
        }
    }

    pub fn push(&mut self, fragment: Fragment) -> Result<()> {
        if fragment.object_id != self.object_id
            || fragment.total != self.total
            || fragment.offset as usize % FRAGMENT_SIZE != 0
            || fragment.offset as usize + fragment.bytes.len() > self.total as usize
            || fragment.bytes.is_empty()
            || fragment.bytes.len() > FRAGMENT_SIZE
        {
            return Err(Error::FragmentConflict);
        }
        if let Some(existing) = self.chunks.get(&fragment.offset) {
            return if existing == &fragment.bytes {
                Ok(())
            } else {
                Err(Error::FragmentConflict)
            };
        }
        self.chunks.insert(fragment.offset, fragment.bytes);
        Ok(())
    }

    pub fn finish(self) -> Result<Vec<u8>> {
        let mut output = Vec::with_capacity(self.total as usize);
        for (expected_offset, (offset, bytes)) in self.chunks.into_iter().enumerate() {
            if offset as usize != expected_offset * FRAGMENT_SIZE {
                return Err(Error::FragmentIncomplete);
            }
            output.extend_from_slice(&bytes);
        }
        if output.len() != self.total as usize {
            return Err(Error::FragmentIncomplete);
        }
        if hash(&[b"fragment-object", &output]) != self.expected_checksum {
            return Err(Error::Integrity);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selective_repeat_accepts_out_of_order_fragments() {
        let object = vec![7; 800];
        let (digest, mut pieces) = fragment(2, &object).unwrap();
        pieces.reverse();
        let mut r = Reassembler::new(2, object.len() as u16, digest);
        for piece in pieces {
            r.push(piece).unwrap();
        }
        assert_eq!(r.finish().unwrap(), object);
    }
}
