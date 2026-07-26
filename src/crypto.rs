use ascon_aead::{
    AsconAead128,
    aead::{Aead, KeyInit, Payload},
};
use ascon_hash::{AsconHash256, AsconXof128, Digest as _, ExtendableOutput, Update, XofReader};
use zeroize::Zeroize;

use crate::{
    Digest, Epoch, Seed,
    error::{Error, Result},
};

pub type AeadKey = [u8; 16];
pub type Nonce = [u8; 16];

pub fn hash(parts: &[&[u8]]) -> Digest {
    let mut h = AsconHash256::new();
    for part in parts {
        ascon_hash::Digest::update(&mut h, part);
    }
    h.finalize().into()
}

pub fn xof(parts: &[&[u8]], output: &mut [u8]) {
    let mut h = AsconXof128::default();
    for part in parts {
        Update::update(&mut h, part);
    }
    let mut reader = h.finalize_xof();
    reader.read(output);
}

/// SP 800-56C-style extract/expand with explicit GarudaNet domain labels.
pub fn derive_key(
    shared_secret: &[u8],
    transcript_hash: &Digest,
    label: &[u8],
    context: &[u8],
    output: &mut [u8],
) {
    let mut prk = [0u8; 32];
    xof(
        &[shared_secret, b"EPICWSN-v1/extract", transcript_hash],
        &mut prk,
    );
    xof(&[&prk, b"EPICWSN-v1/expand", label, context], output);
    prk.zeroize();
}

pub fn ratchet(key: &mut AeadKey, next_epoch: Epoch) {
    let mut old = *key;
    xof(&[&old, b"ratchet", &next_epoch.to_le_bytes()], key);
    old.zeroize();
}

pub fn epoch_seed(seed: &Seed, label: &[u8], epoch: Epoch) -> Seed {
    let mut out = [0u8; 32];
    xof(&[seed, label, &epoch.to_le_bytes()], &mut out);
    out
}

pub fn nonce(cluster: u8, src: u16, direction: u8, epoch: Epoch, sequence: u32) -> Nonce {
    let mut out = [0u8; 16];
    out[0] = cluster;
    out[1..3].copy_from_slice(&src.to_le_bytes());
    out[3] = direction;
    out[4..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..12].copy_from_slice(&sequence.to_le_bytes());
    out
}

pub fn seal(key: &AeadKey, nonce: &Nonce, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = AsconAead128::new_from_slice(key).map_err(|_| Error::Authentication)?;
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Authentication)
}

pub fn open(key: &AeadKey, nonce: &Nonce, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = AsconAead128::new_from_slice(key).map_err(|_| Error::Authentication)?;
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Authentication)
}

pub fn expand_mask(seed: &Seed, epoch: Epoch, dimensions: usize) -> Vec<u32> {
    let mut bytes = vec![0u8; dimensions * 4];
    xof(&[seed, b"pm", &epoch.to_le_bytes()], &mut bytes);
    bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_rejects_header_tampering() {
        let key = [7; 16];
        let n = nonce(1, 42, 0, 3, 9);
        let ct = seal(&key, &n, b"header", b"reading").unwrap();
        assert_eq!(open(&key, &n, b"header", &ct).unwrap(), b"reading");
        assert_eq!(open(&key, &n, b"tampered", &ct), Err(Error::Authentication));
    }

    #[test]
    fn ratchet_changes_key() {
        let mut key = [1; 16];
        let old = key;
        ratchet(&mut key, 2);
        assert_ne!(key, old);
    }
}
