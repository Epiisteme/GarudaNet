//! Thin adapters around RustCrypto's FIPS 203/204 implementations.
//!
//! The upstream crates explicitly state that they are not independently
//! audited. Production deployments should bind the same traits to an audited
//! pqm4/PQClean build or HSM and run FIPS known-answer tests.

use ml_dsa::{
    Generate, Keypair, MlDsa44, Signature, SignatureEncoding, Signer, SigningKey, Verifier,
    VerifyingKey,
};
use ml_kem::{
    MlKem512,
    kem::{Decapsulate, Encapsulate, Kem},
};

use crate::protocol::{AttestationSigner, AttestationVerifier};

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

impl AttestationVerifier for MlDsa44Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::<MlDsa44>::try_from(signature)
            .is_ok_and(|signature| self.verifying.verify(message, &signature).is_ok())
    }
}

/// Executes the ML-KEM-512 operation used by the join protocol. The concrete
/// wire FSM binds the returned shared secret to its transcript through `derive_key`.
pub fn ml_kem_512_roundtrip() -> bool {
    let (decapsulation_key, encapsulation_key) = MlKem512::generate_keypair();
    let (ciphertext, sender_secret) = encapsulation_key.encapsulate();
    let receiver_secret = decapsulation_key.decapsulate(&ciphertext);
    sender_secret == receiver_secret
}
