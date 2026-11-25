//! Byte-oriented Ascon known-answer vectors, run through the project's own
//! wrappers.
//!
//! The ACVP sample sets for Ascon (`acvp_kat.rs`) are bit-oriented and can
//! barely be expressed by the byte-oriented crates. These reference vectors
//! cover every message and associated-data length from 0 to 32 bytes for
//! Ascon-AEAD128, and messages of 0 to 1,024 bytes for Ascon-Hash256 and
//! Ascon-XOF128. `vectors/ascon-reference/MANIFEST.md` gives their source.

use garudanet::{
    crypto::{hash, open, seal, xof},
    error::Error,
};

fn field<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" ="))
        .map(str::trim)
        .unwrap_or_else(|| panic!("vector without {name}: {block}"))
}

fn blocks(text: &str) -> impl Iterator<Item = &str> {
    text.split("\n\n").filter(|block| block.contains("Count"))
}

#[test]
fn ascon_aead128_reference_vectors() {
    let text = include_str!("vectors/ascon-reference/asconaead128.txt");
    let mut cases = 0;
    for block in blocks(text) {
        let count = field(block, "Count");
        let key: [u8; 16] = hex::decode(field(block, "Key"))
            .unwrap()
            .try_into()
            .unwrap();
        let nonce: [u8; 16] = hex::decode(field(block, "Nonce"))
            .unwrap()
            .try_into()
            .unwrap();
        let plaintext = hex::decode(field(block, "PT")).unwrap();
        let aad = hex::decode(field(block, "AD")).unwrap();
        let expected = hex::decode(field(block, "CT")).unwrap();
        // Ciphertext and tag, as the frames and sealed shares carry them.
        let sealed = seal(&key, &nonce, &aad, &plaintext).unwrap();
        assert_eq!(sealed, expected, "seal, count {count}");
        assert_eq!(
            open(&key, &nonce, &aad, &expected).unwrap(),
            plaintext,
            "open, count {count}"
        );
        // One flipped bit in the tag, and one in the associated data, must
        // each be an authentication failure.
        let mut forged = expected.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(
            open(&key, &nonce, &aad, &forged),
            Err(Error::Authentication),
            "forged tag, count {count}"
        );
        let mut other_aad = aad.clone();
        other_aad.push(0);
        assert_eq!(
            open(&key, &nonce, &other_aad, &expected),
            Err(Error::Authentication),
            "extended associated data, count {count}"
        );
        cases += 1;
    }
    assert_eq!(cases, 1_089);
}

#[test]
fn ascon_hash256_reference_vectors() {
    let text = include_str!("vectors/ascon-reference/asconhash256.txt");
    let mut cases = 0;
    for block in blocks(text) {
        let message = hex::decode(field(block, "Msg")).unwrap();
        let expected = hex::decode(field(block, "MD")).unwrap();
        assert_eq!(expected.len(), 32);
        assert_eq!(
            hash(&[&message]).as_slice(),
            expected,
            "count {}",
            field(block, "Count")
        );
        // The wrapper hashes the concatenation of its parts.
        let (left, right) = message.split_at(message.len() / 2);
        assert_eq!(hash(&[left, right]).as_slice(), expected);
        cases += 1;
    }
    assert_eq!(cases, 1_025);
}

#[test]
fn ascon_xof128_reference_vectors() {
    let text = include_str!("vectors/ascon-reference/asconxof128.txt");
    let mut cases = 0;
    for block in blocks(text) {
        let message = hex::decode(field(block, "Msg")).unwrap();
        let expected = hex::decode(field(block, "MD")).unwrap();
        let mut output = vec![0u8; expected.len()];
        xof(&[&message], &mut output);
        assert_eq!(output, expected, "count {}", field(block, "Count"));
        // A shorter output is a prefix of a longer one: the key derivations
        // and the mask expansion rely on it.
        let mut prefix = [0u8; 16];
        xof(&[&message], &mut prefix);
        assert_eq!(prefix, expected[..16]);
        cases += 1;
    }
    assert_eq!(cases, 1_025);
}
