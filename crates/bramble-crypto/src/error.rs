use std::fmt;

/// A key strengthener failed to derive a strengthened key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrengthenerError;

/// An error while generating keys, signing, hashing, or encrypting.
#[derive(Debug)]
pub enum Error {
    Random(getrandom::Error),
    InvalidLength,
    InvalidHex,
    InvalidKey,
    WeakPublicKey,
    FramingTooLarge,
    Strengthener,
}

impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::Random(_), Self::Random(_))
                | (Self::InvalidLength, Self::InvalidLength)
                | (Self::InvalidHex, Self::InvalidHex)
                | (Self::InvalidKey, Self::InvalidKey)
                | (Self::WeakPublicKey, Self::WeakPublicKey)
                | (Self::FramingTooLarge, Self::FramingTooLarge)
                | (Self::Strengthener, Self::Strengthener)
        )
    }
}

impl Eq for Error {}

impl From<getrandom::Error> for Error {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random(error) => write!(f, "random number generation failed: {error}"),
            Self::InvalidLength => f.write_str("invalid key or signature length"),
            Self::InvalidHex => f.write_str("invalid hexadecimal input"),
            Self::InvalidKey => f.write_str("invalid key"),
            Self::WeakPublicKey => f.write_str("public key produced a weak shared secret"),
            Self::FramingTooLarge => f.write_str("input is too large for a 32-bit length prefix"),
            Self::Strengthener => f.write_str("key strengthener failed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Random(error) => Some(error),
            _ => None,
        }
    }
}

/// Why a password-based or secretbox decryption failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptionError {
    /// The ciphertext is malformed or too short.
    InvalidCiphertext,
    /// The key or password did not authenticate the ciphertext.
    InvalidPassword,
    /// The ciphertext needs a key strengthener that is missing or uninitialised.
    KeyStrengthenerError,
}

impl fmt::Display for DecryptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCiphertext => f.write_str("invalid ciphertext"),
            Self::InvalidPassword => f.write_str("invalid password or key"),
            Self::KeyStrengthenerError => f.write_str("key strengthener is unavailable"),
        }
    }
}

impl std::error::Error for DecryptionError {}
