//! Bramble's QR-code key agreement protocol (BQP).
//!
//! The payload carried by the QR code commits to an ephemeral X25519 public
//! key. The two parties exchange ephemeral keys over the transport, derive a
//! shared secret, and exchange MACs over both payloads before deriving the
//! master key. Record framing matches the generic Bramble record format:
//! `[protocol_version, record_type, payload_length_be16, payload]`.

use std::fmt;
use std::io::{self, Read, Write};

use bramble_bdf::Value;
use bramble_crypto::{AgreementKeyPair, AgreementPublicKey, Error as CryptoError, SecretKey};

pub const PROTOCOL_VERSION: u8 = 4;
pub const QR_FORMAT_ID: u8 = 0;
pub const QR_FORMAT_VERSION: u8 = PROTOCOL_VERSION;
pub const COMMIT_LENGTH: usize = 16;
pub const CONFIRMATION_LENGTH: usize = 32;
pub const TRANSPORT_ID_BLUETOOTH: i64 = 0;
pub const TRANSPORT_ID_LAN: i64 = 1;
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 48 * 1024;
pub const RECORD_HEADER_BYTES: usize = 4;

pub const SHARED_SECRET_LABEL: &str = "org.briarproject.bramble.keyagreement/SHARED_SECRET";
pub const MASTER_KEY_LABEL: &str = "org.briarproject.bramble.keyagreement/MASTER_SECRET";
pub const COMMIT_LABEL: &str = "org.briarproject.bramble.keyagreement/COMMIT";
pub const CONFIRMATION_KEY_LABEL: &str = "org.briarproject.bramble.keyagreement/CONFIRMATION_KEY";
pub const CONFIRMATION_MAC_LABEL: &str = "org.briarproject.bramble.keyagreement/CONFIRMATION_MAC";

pub const RECORD_KEY: u8 = 0;
pub const RECORD_CONFIRM: u8 = 1;
pub const RECORD_ABORT: u8 = 2;

/// The two BQP roles. Alice sends her ephemeral key first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAgreementRole {
    Alice,
    Bob,
}

impl KeyAgreementRole {
    pub fn is_alice(self) -> bool {
        self == Self::Alice
    }
}

/// A BQP QR payload: a commitment to an ephemeral key plus zero or more
/// transport descriptors.
#[derive(Clone, Debug, PartialEq)]
pub struct Payload {
    commitment: [u8; COMMIT_LENGTH],
    descriptors: Vec<Value>,
}

impl Payload {
    pub fn new(
        commitment: [u8; COMMIT_LENGTH],
        descriptors: Vec<Value>,
    ) -> Result<Self, KeyAgreementError> {
        for descriptor in &descriptors {
            let Value::List(items) = descriptor else {
                return Err(KeyAgreementError::Protocol(
                    "transport descriptor must be a BDF list",
                ));
            };
            if !matches!(items.first(), Some(Value::Int(_))) {
                return Err(KeyAgreementError::Protocol(
                    "transport descriptor must start with a transport ID",
                ));
            }
        }
        Ok(Self {
            commitment,
            descriptors,
        })
    }

    pub fn commitment(&self) -> &[u8; COMMIT_LENGTH] {
        &self.commitment
    }

    pub fn descriptors(&self) -> &[Value] {
        &self.descriptors
    }

    /// Encodes the QR payload: one format byte followed by a BDF list.
    pub fn encode(&self) -> Vec<u8> {
        let format_and_version = (QR_FORMAT_ID << 5) | QR_FORMAT_VERSION;
        let mut out = vec![format_and_version];
        let mut items = Vec::with_capacity(self.descriptors.len() + 1);
        items.push(Value::Raw(self.commitment.to_vec()));
        items.extend(self.descriptors.iter().cloned());
        out.extend_from_slice(&bramble_bdf::to_vec(&Value::List(items)));
        out
    }

    /// Parses a QR payload and rejects malformed commitments or descriptors.
    pub fn parse(bytes: &[u8]) -> Result<Self, KeyAgreementError> {
        let (&format_and_version, body) = bytes
            .split_first()
            .ok_or(KeyAgreementError::Protocol("empty BQP payload"))?;
        if format_and_version != (QR_FORMAT_ID << 5) | QR_FORMAT_VERSION {
            return Err(KeyAgreementError::Protocol(
                "unsupported BQP payload format or version",
            ));
        }
        let value = bramble_bdf::decode_exact(body)?;
        let Value::List(mut items) = value else {
            return Err(KeyAgreementError::Protocol("BQP payload is not a list"));
        };
        if items.is_empty() {
            return Err(KeyAgreementError::Protocol("BQP payload is empty"));
        }
        let first = items.remove(0);
        let Value::Raw(commitment) = first else {
            return Err(KeyAgreementError::Protocol(
                "BQP commitment is not a raw value",
            ));
        };
        let commitment: [u8; COMMIT_LENGTH] = commitment
            .try_into()
            .map_err(|_| KeyAgreementError::Protocol("invalid BQP commitment length"))?;
        // Match bramble-core's parser: unknown transport descriptors are
        // ignored and do not participate in the confirmation MAC.
        let mut recognised = Vec::new();
        for descriptor in items {
            let Value::List(fields) = &descriptor else {
                return Err(KeyAgreementError::Protocol(
                    "transport descriptor must be a BDF list",
                ));
            };
            match fields.first() {
                Some(Value::Int(id))
                    if *id == TRANSPORT_ID_BLUETOOTH || *id == TRANSPORT_ID_LAN =>
                {
                    recognised.push(descriptor);
                }
                Some(Value::Int(_)) => {}
                _ => {
                    return Err(KeyAgreementError::Protocol(
                        "transport descriptor must start with a transport ID",
                    ));
                }
            }
        }
        Self::new(commitment, recognised)
    }
}

/// Inputs for a BQP confirmation record.
pub struct ConfirmationContext<'a> {
    pub shared_secret: &'a SecretKey,
    pub their_payload: &'a [u8],
    pub our_payload: &'a [u8],
    pub their_public_key: &'a AgreementPublicKey,
    pub our_keypair: &'a AgreementKeyPair,
    pub role: KeyAgreementRole,
    pub alice_record: bool,
}

/// Crypto operations used by BQP. The implementation lives in bramble-core so
/// this crate stays free of concrete crypto wiring.
pub trait KeyAgreementCrypto: Send + Sync {
    fn derive_key_commitment(
        &self,
        public_key: &AgreementPublicKey,
    ) -> Result<[u8; COMMIT_LENGTH], CryptoError>;

    fn derive_shared_secret(
        &self,
        their_public_key: &AgreementPublicKey,
        our_keypair: &AgreementKeyPair,
        role: KeyAgreementRole,
    ) -> Result<SecretKey, CryptoError>;

    fn derive_confirmation_record(
        &self,
        context: &ConfirmationContext<'_>,
    ) -> Result<[u8; CONFIRMATION_LENGTH], CryptoError>;

    fn derive_master_key(&self, shared_secret: &SecretKey) -> Result<SecretKey, CryptoError>;
}

/// BQP failures. `Aborted` is received from the peer; the other variants are
/// local failures that are also reported to the peer when possible.
#[derive(Debug)]
pub enum KeyAgreementError {
    Io(io::Error),
    Crypto(CryptoError),
    Format(bramble_bdf::Error),
    Protocol(&'static str),
    InvalidCommitment,
    InvalidConfirmation,
    Aborted,
}

impl fmt::Display for KeyAgreementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Crypto(error) => write!(f, "crypto error: {error}"),
            Self::Format(error) => write!(f, "BDF error: {error}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::InvalidCommitment => f.write_str("ephemeral key does not match the commitment"),
            Self::InvalidConfirmation => f.write_str("confirmation record does not match"),
            Self::Aborted => f.write_str("peer aborted the key agreement"),
        }
    }
}

impl std::error::Error for KeyAgreementError {}

impl From<io::Error> for KeyAgreementError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<CryptoError> for KeyAgreementError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<bramble_bdf::Error> for KeyAgreementError {
    fn from(error: bramble_bdf::Error) -> Self {
        Self::Format(error)
    }
}

/// Runs BQP over a bidirectional byte stream.
///
/// The caller is responsible for having exchanged QR payloads out of band.
/// The stream must be a real duplex stream: the protocol alternates reads and
/// writes and never buffers both directions simultaneously.
pub fn perform<S: Read + Write>(
    stream: &mut S,
    crypto: &dyn KeyAgreementCrypto,
    our_payload: &Payload,
    their_payload: &Payload,
    our_keypair: &AgreementKeyPair,
    role: KeyAgreementRole,
) -> Result<SecretKey, KeyAgreementError> {
    let result = perform_inner(
        stream,
        crypto,
        our_payload,
        their_payload,
        our_keypair,
        role,
    );
    if result.is_err() {
        let _ = write_record(stream, RECORD_ABORT, &[]);
    }
    result
}

fn perform_inner<S: Read + Write>(
    stream: &mut S,
    crypto: &dyn KeyAgreementCrypto,
    our_payload: &Payload,
    their_payload: &Payload,
    our_keypair: &AgreementKeyPair,
    role: KeyAgreementRole,
) -> Result<SecretKey, KeyAgreementError> {
    let alice = role.is_alice();
    let their_public_key = if alice {
        write_record(stream, RECORD_KEY, our_keypair.public_key().as_bytes())?;
        receive_key(stream, crypto, their_payload)?
    } else {
        let public_key = receive_key(stream, crypto, their_payload)?;
        write_record(stream, RECORD_KEY, our_keypair.public_key().as_bytes())?;
        public_key
    };

    let shared_secret = crypto.derive_shared_secret(&their_public_key, our_keypair, role)?;
    let handshake = Handshake {
        crypto,
        our_payload,
        their_payload,
        their_public_key: &their_public_key,
        our_keypair,
        role,
    };
    if alice {
        handshake.send_confirmation(stream, &shared_secret, true)?;
        handshake.receive_confirmation(stream, &shared_secret)?;
    } else {
        handshake.receive_confirmation(stream, &shared_secret)?;
        handshake.send_confirmation(stream, &shared_secret, false)?;
    }

    Ok(crypto.derive_master_key(&shared_secret)?)
}

struct Handshake<'a> {
    crypto: &'a dyn KeyAgreementCrypto,
    our_payload: &'a Payload,
    their_payload: &'a Payload,
    their_public_key: &'a AgreementPublicKey,
    our_keypair: &'a AgreementKeyPair,
    role: KeyAgreementRole,
}

impl Handshake<'_> {
    fn send_confirmation<S: Write>(
        &self,
        stream: &mut S,
        shared_secret: &SecretKey,
        alice_record: bool,
    ) -> Result<(), KeyAgreementError> {
        let record = self.confirmation_record(shared_secret, alice_record)?;
        write_record(stream, RECORD_CONFIRM, &record)
    }

    fn receive_confirmation<S: Read>(
        &self,
        stream: &mut S,
        shared_secret: &SecretKey,
    ) -> Result<(), KeyAgreementError> {
        let record = read_record(stream, RECORD_CONFIRM)?;
        let expected = self.confirmation_record(shared_secret, !self.role.is_alice())?;
        if !constant_time_eq(&record, &expected) {
            return Err(KeyAgreementError::InvalidConfirmation);
        }
        Ok(())
    }

    fn confirmation_record(
        &self,
        shared_secret: &SecretKey,
        alice_record: bool,
    ) -> Result<[u8; CONFIRMATION_LENGTH], KeyAgreementError> {
        Ok(self
            .crypto
            .derive_confirmation_record(&ConfirmationContext {
                shared_secret,
                their_payload: &self.their_payload.encode(),
                our_payload: &self.our_payload.encode(),
                their_public_key: self.their_public_key,
                our_keypair: self.our_keypair,
                role: self.role,
                alice_record,
            })?)
    }
}

fn receive_key<S: Read>(
    stream: &mut S,
    crypto: &dyn KeyAgreementCrypto,
    their_payload: &Payload,
) -> Result<AgreementPublicKey, KeyAgreementError> {
    let record = read_record(stream, RECORD_KEY)?;
    let public_key: [u8; 32] = record
        .as_slice()
        .try_into()
        .map_err(|_| KeyAgreementError::Protocol("ephemeral public key must be 32 bytes"))?;
    let public_key = AgreementPublicKey::from_bytes(public_key);
    let commitment = crypto.derive_key_commitment(&public_key)?;
    if !constant_time_eq(&commitment, their_payload.commitment()) {
        return Err(KeyAgreementError::InvalidCommitment);
    }
    Ok(public_key)
}

fn write_record<S: Write>(
    stream: &mut S,
    record_type: u8,
    payload: &[u8],
) -> Result<(), KeyAgreementError> {
    if payload.len() > MAX_RECORD_PAYLOAD_BYTES || payload.len() > u16::MAX as usize {
        return Err(KeyAgreementError::Protocol("record payload is too large"));
    }
    let mut header = [0u8; RECORD_HEADER_BYTES];
    header[0] = PROTOCOL_VERSION;
    header[1] = record_type;
    header[2..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()?;
    Ok(())
}

/// Reads the next record of `expected_type`, skipping records with the
/// current protocol version and an unknown type.
fn read_record<S: Read>(stream: &mut S, expected_type: u8) -> Result<Vec<u8>, KeyAgreementError> {
    loop {
        let mut header = [0u8; RECORD_HEADER_BYTES];
        stream.read_exact(&mut header)?;
        let protocol_version = header[0];
        let record_type = header[1];
        let payload_length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if protocol_version != PROTOCOL_VERSION || payload_length > MAX_RECORD_PAYLOAD_BYTES {
            return Err(KeyAgreementError::Protocol("invalid BQP record header"));
        }
        let mut payload = vec![0u8; payload_length];
        stream.read_exact(&mut payload)?;
        if record_type == RECORD_ABORT {
            return Err(KeyAgreementError::Aborted);
        }
        if record_type == expected_type {
            return Ok(payload);
        }
        if record_type != RECORD_KEY && record_type != RECORD_CONFIRM {
            continue;
        }
        return Err(KeyAgreementError::Protocol("unexpected BQP record type"));
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_round_trips() {
        let payload = Payload::new(
            [7u8; COMMIT_LENGTH],
            vec![Value::List(vec![
                Value::Int(1),
                Value::String("lan".into()),
            ])],
        )
        .unwrap();
        let encoded = payload.encode();
        assert_eq!(Payload::parse(&encoded).unwrap(), payload);
    }

    #[test]
    fn payload_parse_drops_unknown_transport_descriptors() {
        let encoded = vec![(QR_FORMAT_ID << 5) | QR_FORMAT_VERSION];
        let mut body = encoded;
        body.extend_from_slice(&bramble_bdf::to_vec(&Value::List(vec![
            Value::Raw(vec![3u8; COMMIT_LENGTH]),
            Value::List(vec![
                Value::Int(TRANSPORT_ID_LAN),
                Value::String("lan".into()),
            ]),
            Value::List(vec![Value::Int(99), Value::String("future".into())]),
        ])));
        let payload = Payload::parse(&body).unwrap();
        assert_eq!(payload.commitment(), &[3u8; COMMIT_LENGTH]);
        assert_eq!(payload.descriptors().len(), 1);
    }

    #[test]
    fn payload_rejects_non_list_descriptor() {
        assert!(matches!(
            Payload::new([0; COMMIT_LENGTH], vec![Value::Int(1)]),
            Err(KeyAgreementError::Protocol(_))
        ));
    }

    #[test]
    fn record_round_trip() {
        let mut bytes = Vec::new();
        write_record(&mut bytes, RECORD_KEY, &[9u8; 32]).unwrap();
        let parsed = read_record(&mut bytes.as_slice(), RECORD_KEY).unwrap();
        assert_eq!(parsed, vec![9u8; 32]);
    }

    #[test]
    fn unknown_record_types_are_skipped() {
        let mut bytes = Vec::new();
        write_record(&mut bytes, 99, b"ignored").unwrap();
        write_record(&mut bytes, RECORD_CONFIRM, &[1u8; 32]).unwrap();
        let parsed = read_record(&mut bytes.as_slice(), RECORD_CONFIRM).unwrap();
        assert_eq!(parsed, vec![1u8; 32]);
    }

    #[test]
    fn abort_record_is_reported() {
        let mut bytes = Vec::new();
        write_record(&mut bytes, RECORD_ABORT, &[]).unwrap();
        assert!(matches!(
            read_record(&mut bytes.as_slice(), RECORD_KEY),
            Err(KeyAgreementError::Aborted)
        ));
    }
}
