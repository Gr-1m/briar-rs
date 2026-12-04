//! BHP contact handshake and transport-key derivation.
//!
//! BQP establishes an authenticated rendezvous connection. BHP then proves
//! possession of the static handshake keys with fresh ephemeral keys. In
//! production BHP runs inside a transport stream; [`perform_bhp`] is generic
//! over `Read + Write` so the transport layer can wrap the connection first.

use std::fmt;
use std::io::{self, Read, Write};

use bramble_api::contact::{
    derive_master_key, prove_ownership, verify_ownership, MAX_RECORD_PAYLOAD_BYTES, PROOF_LENGTH,
    PROTOCOL_MAJOR_VERSION, PROTOCOL_MINOR_VERSION, RECORD_EPHEMERAL_PUBLIC_KEY,
    RECORD_MINOR_VERSION, RECORD_PROOF_OF_OWNERSHIP,
};
use bramble_crypto::{AgreementKeyPair, AgreementPublicKey, Error as CryptoError, SecretKey};
use bramble_transport::keys::{
    derive_handshake_keys, derive_handshake_root_key, derive_static_master_key, is_alice,
    TransportId, TransportKeys,
};
use bramble_transport::Error as TransportError;

/// Result of a successful BHP exchange.
pub struct BhpResult {
    pub master_key: SecretKey,
    pub alice: bool,
}

/// BHP failures.
#[derive(Debug)]
pub enum BhpError {
    Io(io::Error),
    Crypto(CryptoError),
    Protocol(&'static str),
    UnsupportedVersion,
    InvalidProof,
}

impl fmt::Display for BhpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Crypto(error) => write!(f, "crypto error: {error}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::UnsupportedVersion => f.write_str("unsupported BHP minor version"),
            Self::InvalidProof => f.write_str("contact ownership proof does not match"),
        }
    }
}

impl std::error::Error for BhpError {}

impl From<io::Error> for BhpError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CryptoError> for BhpError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// Runs the BHP exchange over an established, preferably transport-encrypted,
/// stream. Both peers must know each other's static handshake public key.
pub fn perform_bhp<S: Read + Write>(
    stream: &mut S,
    our_static_keypair: &AgreementKeyPair,
    their_static_public_key: &AgreementPublicKey,
) -> Result<BhpResult, BhpError> {
    let alice = is_alice(their_static_public_key, our_static_keypair);
    let our_ephemeral_keypair = AgreementKeyPair::generate()?;

    let their_ephemeral_public_key = if alice {
        send_minor_version(stream)?;
        send_ephemeral_key(stream, our_ephemeral_keypair.public_key())?;
        receive_minor_version_and_key(stream)?
    } else {
        let their_key = receive_minor_version_and_key(stream)?;
        send_minor_version(stream)?;
        send_ephemeral_key(stream, our_ephemeral_keypair.public_key())?;
        their_key
    };

    let master_key = derive_master_key(
        their_static_public_key,
        &their_ephemeral_public_key,
        our_static_keypair,
        &our_ephemeral_keypair,
        alice,
    )?;
    let our_proof = prove_ownership(&master_key, alice)?;
    let their_proof = if alice {
        send_proof(stream, &our_proof)?;
        receive_proof(stream)?
    } else {
        let proof = receive_proof(stream)?;
        send_proof(stream, &our_proof)?;
        proof
    };
    if !verify_ownership(&their_proof, &master_key, !alice)? {
        return Err(BhpError::InvalidProof);
    }

    Ok(BhpResult { master_key, alice })
}

/// Static master key and handshake-mode transport keys for a contact.
pub struct ContactTransportKeys {
    pub static_master_key: SecretKey,
    pub handshake_root_key: SecretKey,
    pub transport_keys: TransportKeys,
}

/// Derives the static master key, handshake root key, and initial
/// handshake-mode transport keys for a pending contact or contact.
pub fn derive_contact_transport_keys(
    their_static_public_key: &AgreementPublicKey,
    our_static_keypair: &AgreementKeyPair,
    transport_id: &TransportId,
    time_period: i64,
    pending_contact: bool,
) -> Result<ContactTransportKeys, TransportError> {
    let alice = is_alice(their_static_public_key, our_static_keypair);
    let static_master_key = derive_static_master_key(their_static_public_key, our_static_keypair)?;
    let handshake_root_key = derive_handshake_root_key(&static_master_key, pending_contact)?;
    let transport_keys =
        derive_handshake_keys(transport_id, &handshake_root_key, time_period, alice)?;
    Ok(ContactTransportKeys {
        static_master_key,
        handshake_root_key,
        transport_keys,
    })
}

fn send_minor_version<S: Write>(stream: &mut S) -> Result<(), BhpError> {
    write_record(stream, RECORD_MINOR_VERSION, &[PROTOCOL_MINOR_VERSION])
}

fn send_ephemeral_key<S: Write>(
    stream: &mut S,
    public_key: &AgreementPublicKey,
) -> Result<(), BhpError> {
    write_record(stream, RECORD_EPHEMERAL_PUBLIC_KEY, public_key.as_bytes())
}

fn send_proof<S: Write>(stream: &mut S, proof: &[u8; PROOF_LENGTH]) -> Result<(), BhpError> {
    write_record(stream, RECORD_PROOF_OF_OWNERSHIP, proof)
}

fn receive_minor_version_and_key<S: Read>(stream: &mut S) -> Result<AgreementPublicKey, BhpError> {
    let first = read_record(stream, &[RECORD_MINOR_VERSION, RECORD_EPHEMERAL_PUBLIC_KEY])?;
    let (record_type, payload) = first;
    if record_type == RECORD_MINOR_VERSION {
        if payload.len() != 1 || payload[0] == 0 {
            return Err(BhpError::UnsupportedVersion);
        }
        let (record_type, payload) = read_record(stream, &[RECORD_EPHEMERAL_PUBLIC_KEY])?;
        debug_assert_eq!(record_type, RECORD_EPHEMERAL_PUBLIC_KEY);
        parse_ephemeral_key(&payload)
    } else {
        // Version 0.0 peers omit the minor version record; reject it so the
        // deprecated derivation is never used silently.
        Err(BhpError::UnsupportedVersion)
    }
}

fn parse_ephemeral_key(payload: &[u8]) -> Result<AgreementPublicKey, BhpError> {
    let bytes: [u8; 32] = payload
        .try_into()
        .map_err(|_| BhpError::Protocol("ephemeral public key must be 32 bytes"))?;
    Ok(AgreementPublicKey::from_bytes(bytes))
}

fn receive_proof<S: Read>(stream: &mut S) -> Result<[u8; PROOF_LENGTH], BhpError> {
    let (record_type, payload) = read_record(stream, &[RECORD_PROOF_OF_OWNERSHIP])?;
    debug_assert_eq!(record_type, RECORD_PROOF_OF_OWNERSHIP);
    payload
        .try_into()
        .map_err(|_| BhpError::Protocol("ownership proof must be 32 bytes"))
}

fn write_record<S: Write>(stream: &mut S, record_type: u8, payload: &[u8]) -> Result<(), BhpError> {
    if payload.len() > MAX_RECORD_PAYLOAD_BYTES || payload.len() > u16::MAX as usize {
        return Err(BhpError::Protocol("record payload is too large"));
    }
    let mut header = [0u8; 4];
    header[0] = PROTOCOL_MAJOR_VERSION;
    header[1] = record_type;
    header[2..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

fn read_record<S: Read>(stream: &mut S, expected_types: &[u8]) -> Result<(u8, Vec<u8>), BhpError> {
    loop {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header)?;
        let protocol_version = header[0];
        let record_type = header[1];
        let payload_length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if protocol_version != PROTOCOL_MAJOR_VERSION || payload_length > MAX_RECORD_PAYLOAD_BYTES {
            return Err(BhpError::Protocol("invalid BHP record header"));
        }
        let mut payload = vec![0u8; payload_length];
        stream.read_exact(&mut payload)?;
        if expected_types.contains(&record_type) {
            return Ok((record_type, payload));
        }
        if record_type <= RECORD_MINOR_VERSION {
            return Err(BhpError::Protocol("unexpected BHP record type"));
        }
        // Unknown record types with the current version are ignored.
    }
}
