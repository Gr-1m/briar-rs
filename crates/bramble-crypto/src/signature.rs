use ed25519_dalek::Signature as DalekSignature;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::Error;

/// A 32-byte Ed25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignaturePublicKey([u8; 32]);

impl SignaturePublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Verifies a raw Ed25519 signature, without Bramble's label framing.
    pub fn verify_raw(&self, message: &[u8], signature: &Signature) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        let signature = DalekSignature::from_bytes(signature.as_bytes());
        key.verify(message, &signature).is_ok()
    }
}

/// A 64-byte Ed25519 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature([u8; 64]);

impl Signature {
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub fn to_bytes(self) -> [u8; 64] {
        self.0
    }
}

/// An Ed25519 key pair.
pub struct SignatureKeyPair {
    signing: SigningKey,
    verifying: VerifyingKey,
    public: SignaturePublicKey,
}

impl SignatureKeyPair {
    /// Creates a key pair from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let verifying = signing.verifying_key();
        let public = SignaturePublicKey(verifying.to_bytes());
        Self {
            signing,
            verifying,
            public,
        }
    }

    /// Generates a random key pair.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn public_key(&self) -> &SignaturePublicKey {
        &self.public
    }

    /// Returns the 32-byte Ed25519 seed used by this key pair.
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// Signs a raw message without Bramble's label framing.
    pub fn sign_raw(&self, message: &[u8]) -> Signature {
        let signature = self.signing.sign(message);
        Signature(signature.to_bytes())
    }

    /// Signs a labelled message using Bramble's framing.
    pub fn sign(&self, label: &str, message: &[u8]) -> Result<Signature, Error> {
        let framed = framed(label, message)?;
        Ok(self.sign_raw(&framed))
    }

    /// Verifies a labelled message using Bramble's framing.
    pub fn verify(
        &self,
        signature: &Signature,
        label: &str,
        message: &[u8],
    ) -> Result<bool, Error> {
        let framed = framed(label, message)?;
        Ok(self
            .verifying
            .verify(&framed, &DalekSignature::from_bytes(signature.as_bytes()))
            .is_ok())
    }
}

/// Signs a labelled message.
pub fn sign(label: &str, message: &[u8], keypair: &SignatureKeyPair) -> Result<Signature, Error> {
    keypair.sign(label, message)
}

/// Verifies a labelled message.
pub fn verify_signature(
    signature: &Signature,
    label: &str,
    message: &[u8],
    public_key: &SignaturePublicKey,
) -> Result<bool, Error> {
    let framed = framed(label, message)?;
    Ok(public_key.verify_raw(&framed, signature))
}

fn framed(label: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
    let label = label.as_bytes();
    let label_len = u32::try_from(label.len()).map_err(|_| Error::FramingTooLarge)?;
    let message_len = u32::try_from(message.len()).map_err(|_| Error::FramingTooLarge)?;
    let mut framed = Vec::with_capacity(8 + label.len() + message.len());
    framed.extend_from_slice(&label_len.to_be_bytes());
    framed.extend_from_slice(label);
    framed.extend_from_slice(&message_len.to_be_bytes());
    framed.extend_from_slice(message);
    Ok(framed)
}
