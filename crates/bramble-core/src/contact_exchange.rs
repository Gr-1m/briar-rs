//! Contact exchange over the contact-exchange stream encryption.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};

use bramble_api::contact::{
    ALICE_HEADER_KEY_LABEL, ALICE_NONCE_LABEL, BOB_HEADER_KEY_LABEL, BOB_NONCE_LABEL,
    CONTACT_EXCHANGE_PROTOCOL_VERSION, CONTACT_EXCHANGE_SIGNING_LABEL, CONTACT_INFO_RECORD_TYPE,
};
use bramble_api::crypto::CryptoService;
use bramble_api::identity::{Author, AuthorFactory};
use bramble_bdf::Value;
use bramble_crypto::{Error as CryptoError, SecretKey, SignatureKeyPair, SignaturePublicKey};
use bramble_transport::record::{Record, RecordReader, RecordWriter};
use bramble_transport::stream::{
    FrameDecrypter, FrameEncrypter, StreamDecrypter, StreamEncrypter, StreamReader, StreamWriter,
};
use bramble_transport::Error as TransportError;

pub struct PeerContactInfo {
    pub author: Author,
    pub transport_properties: BTreeMap<String, String>,
    pub timestamp: u64,
}

#[derive(Debug)]
pub enum ContactExchangeError {
    Io(io::Error),
    Transport(TransportError),
    Bdf(bramble_bdf::Error),
    Crypto(CryptoError),
    Protocol(&'static str),
    InvalidSignature,
}

impl fmt::Display for ContactExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Transport(error) => write!(f, "transport error: {error}"),
            Self::Bdf(error) => write!(f, "BDF error: {error}"),
            Self::Crypto(error) => write!(f, "crypto error: {error}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::InvalidSignature => f.write_str("contact exchange signature is invalid"),
        }
    }
}

impl std::error::Error for ContactExchangeError {}

impl From<io::Error> for ContactExchangeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TransportError> for ContactExchangeError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<bramble_bdf::Error> for ContactExchangeError {
    fn from(error: bramble_bdf::Error) -> Self {
        Self::Bdf(error)
    }
}

impl From<CryptoError> for ContactExchangeError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// Exchanges signed contact info over a pair of transport halves.
///
/// The caller has already run BQP and BHP and supplies the BHP master key and
/// role. The record layer is encrypted with the contact-exchange header keys
/// derived from that master key.
pub struct ContactExchangeContext<'a> {
    pub crypto: &'a dyn CryptoService,
    pub authors: &'a dyn AuthorFactory,
    pub master_key: &'a SecretKey,
    pub alice: bool,
    pub local_author: &'a Author,
    pub local_keypair: &'a SignatureKeyPair,
    pub timestamp: u64,
}

pub fn exchange_contact_info<R: Read, W: Write>(
    reader: R,
    writer: W,
    context: &ContactExchangeContext<'_>,
) -> Result<PeerContactInfo, ContactExchangeError> {
    let ContactExchangeContext {
        crypto,
        authors,
        master_key,
        alice,
        local_author,
        local_keypair,
        timestamp,
    } = *context;
    let local_header_key = derive_header_key(crypto, master_key, alice)?;
    let remote_header_key = derive_header_key(crypto, master_key, !alice)?;
    let local_nonce = derive_nonce(crypto, master_key, alice)?;
    let remote_nonce = derive_nonce(crypto, master_key, !alice)?;

    let signature = crypto.sign(CONTACT_EXCHANGE_SIGNING_LABEL, &local_nonce, local_keypair)?;
    let payload = bramble_bdf::to_vec(&Value::List(vec![
        author_to_value(local_author),
        Value::Dictionary(BTreeMap::new()),
        Value::Raw(signature.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| ContactExchangeError::Protocol("timestamp does not fit BDF"))?,
        ),
    ]));
    let record = Record::new(
        CONTACT_EXCHANGE_PROTOCOL_VERSION,
        CONTACT_INFO_RECORD_TYPE,
        payload,
    )?;

    let frame_key = crypto.generate_secret_key()?;
    let nonce_bytes = crypto.generate_unique_id()?;
    let stream_nonce: [u8; 24] = nonce_bytes[..24].try_into().unwrap();
    let encrypter = FrameEncrypter::new(writer, 0, None, stream_nonce, local_header_key, frame_key);
    let mut writer = StreamWriter::new(encrypter);
    let decrypter = FrameDecrypter::new(reader, 0, remote_header_key);
    let mut reader = StreamReader::new(decrypter);

    let peer_payload = if alice {
        write_contact_info(&mut writer, &record)?;
        writer.finish().map_err(ContactExchangeError::from)?;
        read_contact_info(&mut reader)?
    } else {
        let payload = read_contact_info(&mut reader)?;
        write_contact_info(&mut writer, &record)?;
        writer.finish().map_err(ContactExchangeError::from)?;
        payload
    };
    parse_peer(&peer_payload, crypto, authors, &remote_nonce)
}

fn write_contact_info<E: StreamEncrypter>(
    writer: &mut StreamWriter<E>,
    record: &Record,
) -> Result<(), ContactExchangeError> {
    let mut records = RecordWriter::new(writer);
    records.write_record(record)?;
    records.flush()?;
    Ok(())
    // RecordWriter borrows the StreamWriter; its drop ends the borrow, but the
    // stream itself stays open for the final frame written by the caller.
}

fn read_contact_info<D: StreamDecrypter>(
    reader: &mut StreamReader<D>,
) -> Result<Vec<u8>, ContactExchangeError> {
    let mut records = RecordReader::new(reader);
    let record = records
        .read_record_matching(
            |record| {
                record.protocol_version() == CONTACT_EXCHANGE_PROTOCOL_VERSION
                    && record.record_type() == CONTACT_INFO_RECORD_TYPE
            },
            |record| record.protocol_version() == CONTACT_EXCHANGE_PROTOCOL_VERSION,
        )?
        .ok_or(ContactExchangeError::Protocol(
            "missing contact info record",
        ))?;
    Ok(record.payload().to_vec())
}

fn derive_header_key(
    crypto: &dyn CryptoService,
    master_key: &SecretKey,
    alice: bool,
) -> Result<SecretKey, CryptoError> {
    let label = if alice {
        ALICE_HEADER_KEY_LABEL
    } else {
        BOB_HEADER_KEY_LABEL
    };
    crypto.derive_key(label, master_key, &[&[CONTACT_EXCHANGE_PROTOCOL_VERSION]])
}

fn derive_nonce(
    crypto: &dyn CryptoService,
    master_key: &SecretKey,
    alice: bool,
) -> Result<[u8; 32], CryptoError> {
    let label = if alice {
        ALICE_NONCE_LABEL
    } else {
        BOB_NONCE_LABEL
    };
    crypto.mac(label, master_key, &[&[CONTACT_EXCHANGE_PROTOCOL_VERSION]])
}

fn parse_peer(
    payload: &[u8],
    crypto: &dyn CryptoService,
    authors: &dyn AuthorFactory,
    nonce: &[u8; 32],
) -> Result<PeerContactInfo, ContactExchangeError> {
    let value = bramble_bdf::decode_exact(payload)?;
    let Value::List(items) = value else {
        return Err(ContactExchangeError::Protocol(
            "contact info is not a BDF list",
        ));
    };
    if items.len() != 4 {
        return Err(ContactExchangeError::Protocol("invalid contact info size"));
    }
    let author = parse_author(authors, &items[0])?;
    let properties = match &items[1] {
        Value::Dictionary(dict) => dict
            .iter()
            .map(|(key, value)| match value {
                Value::String(value) => Ok((key.clone(), value.clone())),
                _ => Err(ContactExchangeError::Protocol(
                    "transport property must be a string",
                )),
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?,
        _ => {
            return Err(ContactExchangeError::Protocol(
                "transport properties must be a dictionary",
            ))
        }
    };
    let Value::Raw(signature) = &items[2] else {
        return Err(ContactExchangeError::Protocol(
            "contact signature must be raw bytes",
        ));
    };
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| ContactExchangeError::Protocol("signature must be 64 bytes"))?;
    let timestamp = match &items[3] {
        Value::Int(timestamp) if *timestamp >= 0 => *timestamp as u64,
        _ => {
            return Err(ContactExchangeError::Protocol(
                "contact timestamp must be non-negative",
            ))
        }
    };
    let valid = crypto.verify_signature(
        &bramble_crypto::Signature::from_bytes(signature),
        CONTACT_EXCHANGE_SIGNING_LABEL,
        nonce,
        author.public_key(),
    )?;
    if !valid {
        return Err(ContactExchangeError::InvalidSignature);
    }
    Ok(PeerContactInfo {
        author,
        transport_properties: properties,
        timestamp,
    })
}

fn parse_author(
    authors: &dyn AuthorFactory,
    value: &Value,
) -> Result<Author, ContactExchangeError> {
    let Value::List(items) = value else {
        return Err(ContactExchangeError::Protocol("author must be a list"));
    };
    if items.len() != 3 {
        return Err(ContactExchangeError::Protocol("invalid author list"));
    }
    let Value::Int(format_version) = items[0] else {
        return Err(ContactExchangeError::Protocol(
            "author format version must be an integer",
        ));
    };
    if format_version != i64::from(bramble_api::AUTHOR_FORMAT_VERSION) {
        return Err(ContactExchangeError::Protocol(
            "unsupported author format version",
        ));
    }
    let Value::String(name) = &items[1] else {
        return Err(ContactExchangeError::Protocol(
            "author name must be a string",
        ));
    };
    let Value::Raw(public_key) = &items[2] else {
        return Err(ContactExchangeError::Protocol(
            "author public key must be raw bytes",
        ));
    };
    let public_key: [u8; 32] = public_key
        .as_slice()
        .try_into()
        .map_err(|_| ContactExchangeError::Protocol("author public key must be 32 bytes"))?;
    authors
        .create_author(name, SignaturePublicKey::from_bytes(public_key))
        .map_err(|error| {
            ContactExchangeError::Protocol(Box::leak(error.to_string().into_boxed_str()))
        })
}

fn author_to_value(author: &Author) -> Value {
    Value::List(vec![
        Value::Int(i64::from(author.format_version())),
        Value::String(author.name().to_owned()),
        Value::Raw(author.public_key().as_bytes().to_vec()),
    ])
}
