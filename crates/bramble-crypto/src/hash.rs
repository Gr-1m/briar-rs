use blake2::digest::{consts::U32, Digest, KeyInit, Mac, Update};
use blake2::{Blake2b, Blake2bMac};
use subtle::ConstantTimeEq;

use crate::error::Error;
use crate::keys::SecretKey;

fn update_framed<D: Update>(digest: &mut D, label: &str, inputs: &[&[u8]]) -> Result<(), Error> {
    let label = label.as_bytes();
    let len = u32::try_from(label.len()).map_err(|_| Error::FramingTooLarge)?;
    digest.update(&len.to_be_bytes());
    digest.update(label);
    for input in inputs {
        let len = u32::try_from(input.len()).map_err(|_| Error::FramingTooLarge)?;
        digest.update(&len.to_be_bytes());
        digest.update(input);
    }
    Ok(())
}

/// Returns BLAKE2b-256 over the length-prefixed label and inputs.
pub fn hash(label: &str, inputs: &[&[u8]]) -> Result<[u8; 32], Error> {
    let mut digest = Blake2b::<U32>::new();
    update_framed(&mut digest, label, inputs)?;
    let output = digest.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&output);
    Ok(result)
}

/// Returns a keyed BLAKE2b-256 MAC over the length-prefixed label and inputs.
pub fn mac(label: &str, key: &SecretKey, inputs: &[&[u8]]) -> Result<[u8; 32], Error> {
    let mut digest = <Blake2bMac<U32> as KeyInit>::new_from_slice(key.as_bytes())
        .expect("a 32-byte BLAKE2b key is valid");
    update_framed(&mut digest, label, inputs)?;
    let output = digest.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&output);
    Ok(result)
}

/// Verifies a MAC in constant time.
pub fn verify_mac(
    expected: &[u8],
    label: &str,
    key: &SecretKey,
    inputs: &[&[u8]],
) -> Result<bool, Error> {
    let actual = mac(label, key, inputs)?;
    if expected.len() != actual.len() {
        return Ok(false);
    }
    Ok(actual.ct_eq(expected).into())
}

/// Returns an unframed keyed BLAKE2b-256 MAC.
///
/// `mac` adds Bramble's label and length framing; this function is the bare
/// primitive used by the transport tag encoding.
pub fn mac_raw(key: &SecretKey, data: &[u8]) -> [u8; 32] {
    let mut digest = <Blake2bMac<U32> as KeyInit>::new_from_slice(key.as_bytes())
        .expect("a 32-byte BLAKE2b key is valid");
    Mac::update(&mut digest, data);
    let output = digest.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&output);
    result
}

/// Derives a secret key by MACing the given inputs with the given key.
pub fn derive_key(label: &str, key: &SecretKey, inputs: &[&[u8]]) -> Result<SecretKey, Error> {
    Ok(SecretKey::new(mac(label, key, inputs)?))
}
