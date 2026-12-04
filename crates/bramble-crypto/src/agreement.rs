use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::hash::hash;
use crate::keys::SecretKey;

/// A 32-byte X25519 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgreementPublicKey([u8; 32]);

impl AgreementPublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// An X25519 key pair whose private key is stored in clamped form, like
/// `curve25519-java`.
pub struct AgreementKeyPair {
    secret: StaticSecret,
    secret_bytes: Zeroizing<[u8; 32]>,
    public: AgreementPublicKey,
}

impl AgreementKeyPair {
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        let clamped = clamp(secret);
        let secret = StaticSecret::from(clamped);
        let public = AgreementPublicKey(PublicKey::from(&secret).to_bytes());
        Self {
            secret,
            secret_bytes: Zeroizing::new(clamped),
            public,
        }
    }

    pub fn generate() -> Result<Self, Error> {
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret)?;
        Ok(Self::from_secret(&secret))
    }

    pub fn public_key(&self) -> &AgreementPublicKey {
        &self.public
    }

    /// Returns the clamped private key bytes. The caller should zeroize the
    /// returned copy when it is no longer needed.
    pub fn secret_key_bytes(&self) -> [u8; 32] {
        *self.secret_bytes
    }

    /// Performs a raw X25519 agreement, rejecting low-order public keys.
    pub fn diffie_hellman(&self, their_public: &AgreementPublicKey) -> Result<SecretKey, Error> {
        let their_public = PublicKey::from(*their_public.as_bytes());
        let shared = self.secret.diffie_hellman(&their_public);
        if !shared.was_contributory() {
            return Err(Error::WeakPublicKey);
        }
        Ok(SecretKey::new(*shared.as_bytes()))
    }
}

/// Derives a shared secret by hashing a raw X25519 secret and extra inputs.
pub fn derive_shared_secret(
    label: &str,
    their_public: &AgreementPublicKey,
    our_keypair: &AgreementKeyPair,
    inputs: &[&[u8]],
) -> Result<SecretKey, Error> {
    let shared = our_keypair.diffie_hellman(their_public)?;
    let mut framed_inputs: Vec<&[u8]> = Vec::with_capacity(inputs.len() + 1);
    framed_inputs.push(shared.as_bytes());
    framed_inputs.extend_from_slice(inputs);
    Ok(SecretKey::new(hash(label, &framed_inputs)?))
}

/// Derives a shared secret from two static and two ephemeral key pairs.
///
/// This is the modern (post-2023) variant: the first hash input is the
/// ephemeral-ephemeral agreement.
pub fn derive_shared_secret_2dh(
    label: &str,
    their_static_public: &AgreementPublicKey,
    their_ephemeral_public: &AgreementPublicKey,
    our_static_keypair: &AgreementKeyPair,
    our_ephemeral_keypair: &AgreementKeyPair,
    alice: bool,
    inputs: &[&[u8]],
) -> Result<SecretKey, Error> {
    let ee = our_ephemeral_keypair.diffie_hellman(their_ephemeral_public)?;
    let se = our_static_keypair.diffie_hellman(their_ephemeral_public)?;
    let es = our_ephemeral_keypair.diffie_hellman(their_static_public)?;
    let (second, third) = if alice { (se, es) } else { (es, se) };
    combine(label, &ee, &second, &third, inputs)
}

/// Deprecated variant kept for the historical static/ephemeral derivation.
#[deprecated(note = "use derive_shared_secret_2dh for new protocols")]
pub fn derive_shared_secret_badly(
    label: &str,
    their_static_public: &AgreementPublicKey,
    their_ephemeral_public: &AgreementPublicKey,
    our_static_keypair: &AgreementKeyPair,
    our_ephemeral_keypair: &AgreementKeyPair,
    alice: bool,
    inputs: &[&[u8]],
) -> Result<SecretKey, Error> {
    let ss = our_static_keypair.diffie_hellman(their_static_public)?;
    let se = our_static_keypair.diffie_hellman(their_ephemeral_public)?;
    let es = our_ephemeral_keypair.diffie_hellman(their_static_public)?;
    let (second, third) = if alice { (se, es) } else { (es, se) };
    combine(label, &ss, &second, &third, inputs)
}

fn combine(
    label: &str,
    first: &SecretKey,
    second: &SecretKey,
    third: &SecretKey,
    inputs: &[&[u8]],
) -> Result<SecretKey, Error> {
    let mut framed_inputs: Vec<&[u8]> = Vec::with_capacity(inputs.len() + 3);
    framed_inputs.push(first.as_bytes());
    framed_inputs.push(second.as_bytes());
    framed_inputs.push(third.as_bytes());
    framed_inputs.extend_from_slice(inputs);
    Ok(SecretKey::new(hash(label, &framed_inputs)?))
}

fn clamp(secret: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *secret;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    clamped
}
