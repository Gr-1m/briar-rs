use crypto_secretbox::{
    aead::{Aead, KeyInit},
    Nonce, XSalsa20Poly1305,
};

use crate::error::DecryptionError;
use crate::keys::SecretKey;

/// Length of the Poly1305 MAC prepended to the ciphertext.
pub const MAC_BYTES: usize = 16;
/// Length of the XSalsa20 nonce.
pub const NONCE_BYTES: usize = 24;

/// Encrypts with XSalsa20-Poly1305 and prepends the 16-byte MAC.
///
/// The output is the same as NaCl `crypto_secretbox` and matches the
/// `XSalsa20Poly1305AuthenticatedCipher` used by bramble-core.
pub fn encrypt(key: &SecretKey, nonce: &[u8; NONCE_BYTES], plaintext: &[u8]) -> Vec<u8> {
    let cipher =
        XSalsa20Poly1305::new_from_slice(key.as_bytes()).expect("a 32-byte XSalsa20 key is valid");
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .expect("encryption with a valid key and nonce cannot fail")
}

/// Decrypts a MAC-prefixed XSalsa20-Poly1305 ciphertext.
pub fn decrypt(
    key: &SecretKey,
    nonce: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
) -> Result<Vec<u8>, DecryptionError> {
    let cipher = XSalsa20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| DecryptionError::InvalidCiphertext)?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| DecryptionError::InvalidCiphertext)
}
