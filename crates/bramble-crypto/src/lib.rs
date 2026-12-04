//! Bramble cryptographic primitives.
#![forbid(unsafe_code)]
//!
//! The crate implements the wire-compatible operations used by bramble-core:
//! BLAKE2b-256 hashing and MACs with 32-bit length framing, labelled Ed25519
//! signatures, X25519 agreements, XSalsa20-Poly1305 secretbox, scrypt-based
//! password encryption, ASCII armour, and v3 onion address encoding.
//!
//! The SEC1/brainpool ECIES path used only by the developer reporting tool is
//! intentionally not part of this crate.

pub mod agreement;
pub mod armour;
pub mod error;
pub mod hash;
pub mod keys;
pub mod onion;
pub mod password;
pub mod secretbox;
pub mod signature;

#[allow(deprecated)]
pub use agreement::{
    derive_shared_secret, derive_shared_secret_2dh, derive_shared_secret_badly, AgreementKeyPair,
    AgreementPublicKey,
};
pub use armour::{ascii_armour_unwrap, ascii_armour_wrap};
pub use error::{DecryptionError, Error, StrengthenerError};
pub use hash::{derive_key, hash, mac, mac_raw, verify_mac};
pub use keys::{generate_secret_key, generate_unique_id, SecretKey};
pub use onion::encode_onion;
pub use password::{
    decrypt_with_password, encrypt_with_password, is_encrypted_with_strengthened_key,
    KeyStrengthener, DEFAULT_SCRYPT_COST,
};
pub use secretbox::{
    decrypt as secretbox_decrypt, encrypt as secretbox_encrypt, MAC_BYTES, NONCE_BYTES,
};
pub use signature::{sign, verify_signature, Signature, SignatureKeyPair, SignaturePublicKey};
