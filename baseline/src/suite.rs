//! X25519 and Ed25519 behind the interfaces GarudaNet uses for its own suite.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use garudanet::{
    Seed,
    crypto::os_random,
    error::{Error, Result},
    protocol::{AttestationSigner, AttestationVerifier},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub const X25519_PUBLIC_KEY_BYTES: usize = 32;
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// An Ed25519 identity key.
pub struct Ed25519Identity {
    key: SigningKey,
}

impl Ed25519Identity {
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        os_random(&mut seed)?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { key })
    }

    pub fn verifier(&self) -> Ed25519Verifier {
        Ed25519Verifier {
            key: self.key.verifying_key(),
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.key.verifying_key().to_bytes().to_vec()
    }
}

impl AttestationSigner for Ed25519Identity {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).to_bytes().to_vec()
    }
}

/// An Ed25519 verification key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519Verifier {
    key: VerifyingKey,
}

impl Ed25519Verifier {
    pub fn from_public_key_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; ED25519_PUBLIC_KEY_BYTES] =
            bytes.try_into().map_err(|_| Error::Authentication)?;
        VerifyingKey::from_bytes(&bytes)
            .map(|key| Self { key })
            .map_err(|_| Error::Authentication)
    }

    pub fn public_key_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_BYTES] {
        self.key.to_bytes()
    }
}

/// Verifies a set of Ed25519 signatures together, which costs about half of
/// verifying them one by one. Either every signature is valid or the call
/// fails; it does not say which signature is at fault. The three slices run
/// in parallel.
pub fn verify_batch(
    messages: &[&[u8]],
    signatures: &[&[u8]],
    verifiers: &[&Ed25519Verifier],
) -> bool {
    if messages.len() != signatures.len() || messages.len() != verifiers.len() {
        return false;
    }
    let Ok(signatures) = signatures
        .iter()
        .map(|signature| Signature::from_slice(signature))
        .collect::<core::result::Result<Vec<_>, _>>()
    else {
        return false;
    };
    let keys: Vec<VerifyingKey> = verifiers.iter().map(|verifier| verifier.key).collect();
    ed25519_dalek::verify_batch(messages, &signatures, &keys).is_ok()
}

impl AttestationVerifier for Ed25519Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::from_slice(signature)
            .map(|signature| self.key.verify(message, &signature).is_ok())
            .unwrap_or(false)
    }
}

/// An X25519 key pair. The secret can be exported, because the protocol of
/// Bonawitz et al. secret-shares it.
pub struct DhKey {
    secret: StaticSecret,
    public: [u8; X25519_PUBLIC_KEY_BYTES],
}

impl DhKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        os_random(&mut bytes)?;
        let key = Self::from_secret_bytes(bytes);
        bytes.zeroize();
        Ok(key)
    }

    pub fn from_secret_bytes(bytes: Seed) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn public_key(&self) -> [u8; X25519_PUBLIC_KEY_BYTES] {
        self.public
    }

    pub fn secret_bytes(&self) -> Seed {
        self.secret.to_bytes()
    }

    /// The X25519 shared secret with `peer`. A low-order peer key, which
    /// would give a secret the peer did not contribute to, is refused.
    pub fn agree(&self, peer: &[u8; X25519_PUBLIC_KEY_BYTES]) -> Result<Seed> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(Error::Authentication);
        }
        Ok(shared.to_bytes())
    }
}

/// A private X25519 key rebuilt from its shares. The server of Bonawitz et
/// al. needs only its shared secrets, so its public key is never computed.
pub struct RecoveredDhKey {
    secret: StaticSecret,
}

impl RecoveredDhKey {
    pub fn from_secret_bytes(bytes: Seed) -> Self {
        Self {
            secret: StaticSecret::from(bytes),
        }
    }

    pub fn agree(&self, peer: &[u8; X25519_PUBLIC_KEY_BYTES]) -> Result<Seed> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(Error::Authentication);
        }
        Ok(shared.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7748, section 6.1.
    #[test]
    fn x25519_matches_rfc_7748() {
        let hex = |s: &str| -> [u8; 32] {
            let bytes: Vec<u8> = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect();
            bytes.try_into().unwrap()
        };
        let alice = DhKey::from_secret_bytes(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let bob = DhKey::from_secret_bytes(hex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        assert_eq!(
            alice.public_key(),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob.public_key(),
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(alice.agree(&bob.public_key()).unwrap(), shared);
        assert_eq!(bob.agree(&alice.public_key()).unwrap(), shared);
    }

    #[test]
    fn an_exported_secret_rebuilds_the_same_key() {
        let key = DhKey::generate().unwrap();
        let peer = DhKey::generate().unwrap();
        let rebuilt = DhKey::from_secret_bytes(key.secret_bytes());
        assert_eq!(rebuilt.public_key(), key.public_key());
        assert_eq!(
            rebuilt.agree(&peer.public_key()).unwrap(),
            peer.agree(&key.public_key()).unwrap()
        );
    }

    #[test]
    fn a_low_order_peer_key_is_refused() {
        let key = DhKey::generate().unwrap();
        assert_eq!(key.agree(&[0u8; 32]), Err(Error::Authentication));
    }

    #[test]
    fn a_batch_is_accepted_whole_or_not_at_all() {
        let identities: Vec<Ed25519Identity> = (0..5)
            .map(|_| Ed25519Identity::generate().unwrap())
            .collect();
        let verifiers: Vec<Ed25519Verifier> = identities.iter().map(|i| i.verifier()).collect();
        let messages: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 40]).collect();
        let mut signatures: Vec<Vec<u8>> = identities
            .iter()
            .zip(&messages)
            .map(|(identity, message)| identity.sign(message))
            .collect();
        let check = |signatures: &[Vec<u8>], messages: &[Vec<u8>]| {
            verify_batch(
                &messages.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                &signatures.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                &verifiers.iter().collect::<Vec<_>>(),
            )
        };
        assert!(check(&signatures, &messages));
        assert!(verify_batch(&[], &[], &[]));
        let mut other = messages.clone();
        other[3][0] ^= 1;
        assert!(!check(&signatures, &other));
        signatures[4][10] ^= 1;
        assert!(!check(&signatures, &messages));
        signatures[4].truncate(63);
        assert!(!check(&signatures, &messages));
        assert!(!verify_batch(&[b"m"], &[], &[]));
    }

    #[test]
    fn a_recovered_key_agrees_like_the_original() {
        let key = DhKey::generate().unwrap();
        let peer = DhKey::generate().unwrap();
        let recovered = RecoveredDhKey::from_secret_bytes(key.secret_bytes());
        assert_eq!(
            recovered.agree(&peer.public_key()).unwrap(),
            key.agree(&peer.public_key()).unwrap()
        );
        assert_eq!(recovered.agree(&[0u8; 32]), Err(Error::Authentication));
    }

    #[test]
    fn ed25519_signs_and_rejects() {
        let identity = Ed25519Identity::generate().unwrap();
        let verifier =
            Ed25519Verifier::from_public_key_bytes(&identity.public_key_bytes()).unwrap();
        let signature = identity.sign(b"message");
        assert_eq!(signature.len(), ED25519_SIGNATURE_BYTES);
        assert!(verifier.verify(b"message", &signature));
        assert!(!verifier.verify(b"another", &signature));
        assert!(!verifier.verify(b"message", &signature[..63]));
        let other = Ed25519Identity::generate().unwrap().verifier();
        assert!(!other.verify(b"message", &signature));
    }
}
