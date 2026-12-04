use sha3::{Digest, Sha3_256};

const ONION_VERSION: u8 = 3;
const ONION_CHECKSUM_BYTES: usize = 2;
const ONION_LABEL: &[u8] = b".onion checksum";

/// Encodes the v3 onion address for a 32-byte Ed25519 public key.
pub fn encode_onion(public_key: &[u8; 32]) -> String {
    let mut digest = Sha3_256::new();
    digest.update(ONION_LABEL);
    digest.update(public_key);
    digest.update([ONION_VERSION]);
    let checksum = digest.finalize();

    let mut address = [0u8; 32 + ONION_CHECKSUM_BYTES + 1];
    address[..32].copy_from_slice(public_key);
    address[32..34].copy_from_slice(&checksum[..ONION_CHECKSUM_BYTES]);
    address[34] = ONION_VERSION;

    base32_encode(&address).to_ascii_lowercase()
}

fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut output = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(ALPHABET[((buffer >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(ALPHABET[((buffer << (5 - bits)) & 0x1F) as usize] as char);
    }
    output
}
