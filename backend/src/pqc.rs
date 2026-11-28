//! Thin adapters around RustCrypto's FIPS 203/204 implementations.
//!
//! The upstream crates explicitly state that they are not independently
//! audited. Production deployments should bind the same traits to an audited
//! pqm4/PQClean build or HSM and run FIPS known-answer tests.

use ml_dsa::{
    Generate, Keypair, MlDsa44, MlDsa65, Signature, SignatureEncoding, Signer, SigningKey,
    Verifier, VerifyingKey,
};
use ml_kem::{
    EncapsulationKey, MlKem512,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    Seed,
    error::{Error, Result},
    protocol::{AttestationSigner, AttestationVerifier},
};

pub const ML_KEM_512_PUBLIC_KEY_BYTES: usize = 800;
pub const ML_KEM_512_CIPHERTEXT_BYTES: usize = 768;
pub const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const CRYPTO_PROVENANCE: &str = include_str!("../../security/crypto-provenance.toml");

pub trait DeviceIdentity {
    fn public_key_bytes(&self) -> Vec<u8>;
}

impl DeviceIdentity for MlDsa44Identity {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key_bytes()
    }
}

impl DeviceIdentity for MlDsa65Identity {
    fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key_bytes()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem512SharedSecret(Seed);

impl MlKem512SharedSecret {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Host-reference lifecycle wrapper for one ephemeral ML-KEM-512
/// decapsulation key.
///
/// The private key is never serialised or returned by this API.  The enabled
/// `ml-kem/zeroize` feature gives the underlying key a `ZeroizeOnDrop`
/// implementation.  Production embedded builds must replace this host-memory
/// boundary with `garudanet_core::ProtectedKemStore` so the private key never
/// leaves secure hardware or the TrustZone secure world.
pub struct MlKem512Decapsulator {
    key: Option<ml_kem::ml_kem_512::DecapsulationKey>,
}

impl MlKem512Decapsulator {
    pub fn generate() -> Self {
        fn require_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        require_zeroize_on_drop::<ml_kem::ml_kem_512::DecapsulationKey>();
        let (key, _) = MlKem512::generate_keypair();
        Self { key: Some(key) }
    }

    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        let key = self.key.as_ref().ok_or(Error::InvalidState)?;
        Ok(key.encapsulation_key().to_bytes().as_slice().to_vec())
    }

    /// Performs the only permitted private-key operation and destroys the
    /// decapsulation key before returning either success or failure.
    pub fn decapsulate_and_erase(&mut self, ciphertext: &[u8]) -> Result<MlKem512SharedSecret> {
        let key = self.key.take().ok_or(Error::InvalidState)?;
        let decapsulation = key.decapsulate_slice(ciphertext);

        // `DecapsulationKey::drop` zeroizes its PKE secret, seed and implicit-
        // rejection value before releasing their backing storage.
        drop(key);
        self.verify_erased()?;

        let mut secret = decapsulation.map_err(|_| Error::InvalidFrame)?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(secret.as_slice());
        secret.zeroize();
        Ok(MlKem512SharedSecret(bytes))
    }

    /// Destroys an unused key when a join is cancelled or fails before M2.
    pub fn erase(&mut self) -> Result<()> {
        if let Some(key) = self.key.take() {
            drop(key);
        }
        self.verify_erased()
    }

    pub fn is_erased(&self) -> bool {
        self.key.is_none()
    }

    pub fn verify_erased(&self) -> Result<()> {
        if self.is_erased() {
            Ok(())
        } else {
            Err(Error::KeyErasure)
        }
    }
}

impl Drop for MlKem512Decapsulator {
    fn drop(&mut self) {
        // Covers every early-return and interrupted host-reference join path.
        // The underlying key's Drop implementation performs the zeroization.
        if let Some(key) = self.key.take() {
            drop(key);
        }
    }
}

/// ML-KEM-512 decapsulation key for one mask-key generation.
///
/// Unlike the single-use join key above, this key decapsulates one ciphertext
/// from every lower-numbered peer while pairwise mask roots are established.
/// ML-KEM is IND-CCA2 secure, so repeated decapsulation under one key is
/// sound. The key is destroyed when establishment finishes or is abandoned.
pub struct MlKem512GenerationKey {
    key: Option<ml_kem::ml_kem_512::DecapsulationKey>,
}

impl MlKem512GenerationKey {
    pub fn generate() -> Self {
        let (key, _) = MlKem512::generate_keypair();
        Self { key: Some(key) }
    }

    /// The key that FIPS 203 key generation yields from the 64-byte seed
    /// `d || z`. A sensor that committed its generation keys rebuilds each
    /// one this way.
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let mut seed = ml_kem::Seed::from(*seed);
        let key = ml_kem::ml_kem_512::DecapsulationKey::from_seed(seed);
        seed.zeroize();
        Self { key: Some(key) }
    }

    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        let key = self.key.as_ref().ok_or(Error::InvalidState)?;
        Ok(key.encapsulation_key().to_bytes().as_slice().to_vec())
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<MlKem512SharedSecret> {
        let key = self.key.as_ref().ok_or(Error::InvalidState)?;
        let mut secret = key
            .decapsulate_slice(ciphertext)
            .map_err(|_| Error::InvalidFrame)?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(secret.as_slice());
        secret.zeroize();
        Ok(MlKem512SharedSecret(bytes))
    }

    /// Destroys the key. The underlying type zeroizes itself on drop.
    pub fn erase(&mut self) -> Result<()> {
        if let Some(key) = self.key.take() {
            drop(key);
        }
        if self.is_erased() {
            Ok(())
        } else {
            Err(Error::KeyErasure)
        }
    }

    pub fn is_erased(&self) -> bool {
        self.key.is_none()
    }
}

pub fn ml_kem_512_encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, MlKem512SharedSecret)> {
    let encoded: ml_kem::kem::Key<EncapsulationKey<MlKem512>> =
        public_key.try_into().map_err(|_| Error::InvalidFrame)?;
    let key = EncapsulationKey::<MlKem512>::new(&encoded).map_err(|_| Error::Authentication)?;
    let (ciphertext, secret) = key.encapsulate();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(secret.as_slice());
    Ok((ciphertext.as_slice().to_vec(), MlKem512SharedSecret(bytes)))
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem512Session {
    pub ciphertext: Vec<u8>,
    shared_secret: Seed,
}

impl MlKem512Session {
    pub fn shared_secret(&self) -> &[u8] {
        &self.shared_secret
    }
}

pub struct MlDsa44Identity {
    signing: SigningKey<MlDsa44>,
}

impl MlDsa44Identity {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::<MlDsa44>::generate(),
        }
    }
    pub fn verifier(&self) -> MlDsa44Verifier {
        MlDsa44Verifier {
            verifying: self.signing.verifying_key(),
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        ml_dsa::KeyExport::to_bytes(&self.signing.verifying_key())
            .as_slice()
            .to_vec()
    }
}

impl AttestationSigner for MlDsa44Identity {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature<MlDsa44> = self.signing.sign(message);
        signature.to_bytes().as_slice().to_vec()
    }
}

pub struct MlDsa44Verifier {
    verifying: VerifyingKey<MlDsa44>,
}

impl MlDsa44Verifier {
    pub fn from_public_key_bytes(public_key: &[u8]) -> Result<Self> {
        let encoded: ml_dsa::EncodedVerifyingKey<MlDsa44> =
            public_key.try_into().map_err(|_| Error::InvalidFrame)?;
        Ok(Self {
            verifying: <VerifyingKey<MlDsa44> as ml_dsa::KeyInit>::new(&encoded),
        })
    }
}

impl AttestationVerifier for MlDsa44Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::<MlDsa44>::try_from(signature)
            .is_ok_and(|signature| self.verifying.verify(message, &signature).is_ok())
    }
}

/// PA / gateway identity at NIST SL-3 (ML-DSA-65).
/// Sensors remain at ML-DSA-44 (SL-2) to conserve energy and code size.
pub struct MlDsa65Identity {
    signing: SigningKey<MlDsa65>,
}

impl Drop for MlDsa65Identity {
    fn drop(&mut self) {
        // SigningKey<MlDsa65> does not implement Zeroize in ml-dsa 0.1.1;
        // the signing key data is heap-allocated and dropped normally.
    }
}

impl Zeroize for MlDsa65Identity {
    fn zeroize(&mut self) {
        // SigningKey<MlDsa65> does not implement Zeroize in ml-dsa 0.1.1.
    }
}

impl MlDsa65Identity {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::<MlDsa65>::generate(),
        }
    }
    pub fn verifier(&self) -> MlDsa65Verifier {
        MlDsa65Verifier {
            verifying: self.signing.verifying_key(),
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        ml_dsa::KeyExport::to_bytes(&self.signing.verifying_key())
            .as_slice()
            .to_vec()
    }

    pub fn signing_key_bytes(&self) -> Vec<u8> {
        self.signing.to_bytes().as_slice().to_vec()
    }
}

impl AttestationSigner for MlDsa65Identity {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature<MlDsa65> = self.signing.sign(message);
        signature.to_bytes().as_slice().to_vec()
    }
}

pub struct MlDsa65Verifier {
    verifying: VerifyingKey<MlDsa65>,
}

impl MlDsa65Verifier {
    pub fn from_public_key_bytes(public_key: &[u8]) -> Result<Self> {
        let encoded: ml_dsa::EncodedVerifyingKey<MlDsa65> =
            public_key.try_into().map_err(|_| Error::InvalidFrame)?;
        Ok(Self {
            verifying: <VerifyingKey<MlDsa65> as ml_dsa::KeyInit>::new(&encoded),
        })
    }

    pub fn from_signing_key(signing: &MlDsa65Identity) -> Self {
        Self {
            verifying: signing.signing.verifying_key(),
        }
    }
}

impl AttestationVerifier for MlDsa65Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::<MlDsa65>::try_from(signature)
            .is_ok_and(|signature| self.verifying.verify(message, &signature).is_ok())
    }
}

/// Executes the ML-KEM-512 operation used by the join protocol. The concrete
/// wire FSM binds the returned shared secret to its transcript through `derive_key`.
pub fn ml_kem_512_roundtrip() -> bool {
    let session = ml_kem_512_establish();
    session.ciphertext.len() == 768 && session.shared_secret.iter().any(|byte| *byte != 0)
}

/// Performs a real ML-KEM-512 encapsulation/decapsulation and retains only the
/// decapsulated 32-byte session secret. The secret is zeroized when dropped.
pub fn ml_kem_512_establish() -> MlKem512Session {
    let (decapsulation_key, encapsulation_key) = MlKem512::generate_keypair();
    let (ciphertext, mut sender_secret) = encapsulation_key.encapsulate();
    let mut receiver_secret = decapsulation_key.decapsulate(&ciphertext);
    assert_eq!(
        sender_secret, receiver_secret,
        "ML-KEM decapsulation mismatch"
    );
    let mut shared_secret = [0u8; 32];
    shared_secret.copy_from_slice(receiver_secret.as_slice());
    sender_secret.zeroize();
    receiver_secret.zeroize();
    MlKem512Session {
        ciphertext: ciphertext.as_slice().to_vec(),
        shared_secret,
    }
}
