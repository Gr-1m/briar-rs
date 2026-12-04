use scrypt::{scrypt, Params};

use crate::error::{DecryptionError, Error, StrengthenerError};
use crate::keys::SecretKey;
use crate::secretbox;

/// Default scrypt cost parameter (N) for new ciphertexts.
pub const DEFAULT_SCRYPT_COST: u32 = 1 << 14;

const SALT_BYTES: usize = 32;
const IV_BYTES: usize = 24;
const COST_BYTES: usize = 4;
const FORMAT_SCRYPT: u8 = 0;
const FORMAT_SCRYPT_STRENGTHENED: u8 = 1;
const MIN_FORMAT_BYTES: usize = 1 + SALT_BYTES + COST_BYTES + IV_BYTES + secretbox::MAC_BYTES;
// bramble-core never generates a cost above this (ScryptKdf.MAX_COST).
const MAX_SCRYPT_COST: u32 = 1 << 20;

/// Strengthens a password-derived key, for example with an Android Keystore
/// or a hardware security module.
pub trait KeyStrengthener {
    fn is_initialised(&self) -> bool;
    fn strengthen_key(&self, key: SecretKey) -> Result<SecretKey, StrengthenerError>;
}

/// Encrypts and authenticates storage data with a password.
///
/// The output layout matches bramble-core:
/// `format(1) || salt(32) || cost(4 BE) || IV(24) || ciphertext+MAC`.
pub fn encrypt_with_password(
    plaintext: &[u8],
    password: &str,
    strengthener: Option<&dyn KeyStrengthener>,
) -> Result<Vec<u8>, Error> {
    let mut salt = [0u8; SALT_BYTES];
    getrandom::getrandom(&mut salt)?;
    let mut iv = [0u8; IV_BYTES];
    getrandom::getrandom(&mut iv)?;

    let key = derive_key(password, &salt, DEFAULT_SCRYPT_COST)?;
    let (format, key) = match strengthener {
        Some(strengthener) => (
            FORMAT_SCRYPT_STRENGTHENED,
            strengthener
                .strengthen_key(key)
                .map_err(|_| Error::Strengthener)?,
        ),
        None => (FORMAT_SCRYPT, key),
    };
    let ciphertext = secretbox::encrypt(&key, &iv, plaintext);

    let mut output = Vec::with_capacity(MIN_FORMAT_BYTES + plaintext.len());
    output.push(format);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&DEFAULT_SCRYPT_COST.to_be_bytes());
    output.extend_from_slice(&iv);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decrypts data produced by [`encrypt_with_password`].
pub fn decrypt_with_password(
    ciphertext: &[u8],
    password: &str,
    strengthener: Option<&dyn KeyStrengthener>,
) -> Result<Vec<u8>, DecryptionError> {
    if ciphertext.len() < MIN_FORMAT_BYTES {
        return Err(DecryptionError::InvalidCiphertext);
    }
    let format = ciphertext[0];
    if format != FORMAT_SCRYPT && format != FORMAT_SCRYPT_STRENGTHENED {
        return Err(DecryptionError::InvalidCiphertext);
    }

    let salt = &ciphertext[1..1 + SALT_BYTES];
    let cost_start = 1 + SALT_BYTES;
    let cost = u32::from_be_bytes(
        ciphertext[cost_start..cost_start + COST_BYTES]
            .try_into()
            .expect("fixed-size slice"),
    );
    if !(2..=MAX_SCRYPT_COST).contains(&cost) {
        return Err(DecryptionError::InvalidCiphertext);
    }

    let iv_start = cost_start + COST_BYTES;
    let iv: [u8; IV_BYTES] = ciphertext[iv_start..iv_start + IV_BYTES]
        .try_into()
        .expect("fixed-size slice");
    let payload = &ciphertext[iv_start + IV_BYTES..];

    let mut key =
        derive_key(password, salt, cost).map_err(|_| DecryptionError::InvalidCiphertext)?;
    if format == FORMAT_SCRYPT_STRENGTHENED {
        let strengthener = strengthener.ok_or(DecryptionError::KeyStrengthenerError)?;
        if !strengthener.is_initialised() {
            return Err(DecryptionError::KeyStrengthenerError);
        }
        key = strengthener
            .strengthen_key(key)
            .map_err(|_| DecryptionError::KeyStrengthenerError)?;
    }

    secretbox::decrypt(&key, &iv, payload).map_err(|_| DecryptionError::InvalidPassword)
}

/// Returns true if the ciphertext was encrypted with a strengthened key.
pub fn is_encrypted_with_strengthened_key(ciphertext: &[u8]) -> bool {
    ciphertext.first() == Some(&FORMAT_SCRYPT_STRENGTHENED)
}

fn derive_key(password: &str, salt: &[u8], cost: u32) -> Result<SecretKey, Error> {
    if cost < 2 || !cost.is_power_of_two() {
        return Err(Error::InvalidKey);
    }
    // scrypt's Params takes log2(N).
    let log_n = cost.trailing_zeros() as u8;
    let params = Params::new(log_n, 8, 1, 32).map_err(|_| Error::InvalidKey)?;
    let mut output = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut output).map_err(|_| Error::InvalidKey)?;
    Ok(SecretKey::new(output))
}
