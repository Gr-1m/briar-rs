use std::fmt;
use std::io;

/// Errors shared by the record, stream, reordering, and key modules.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Crypto(bramble_crypto::Error),
    Format,
    PayloadTooLarge,
    UnexpectedEof,
    UnexpectedRecord,
    BufferTooSmall,
    InvalidTransportId,
    InvalidTimePeriod,
    InvalidKeyPeriods,
    InvalidStreamNumber,
    WindowBase,
    WindowIndex,
    WindowAlreadySeen,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(error)
        }
    }
}

impl From<bramble_crypto::Error> for Error {
    fn from(error: bramble_crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Io(a), Self::Io(b)) => {
                a.kind() == b.kind() && a.raw_os_error() == b.raw_os_error()
            }
            (Self::Crypto(a), Self::Crypto(b)) => a == b,
            (Self::Format, Self::Format)
            | (Self::PayloadTooLarge, Self::PayloadTooLarge)
            | (Self::UnexpectedEof, Self::UnexpectedEof)
            | (Self::UnexpectedRecord, Self::UnexpectedRecord)
            | (Self::BufferTooSmall, Self::BufferTooSmall)
            | (Self::InvalidTransportId, Self::InvalidTransportId)
            | (Self::InvalidTimePeriod, Self::InvalidTimePeriod)
            | (Self::InvalidKeyPeriods, Self::InvalidKeyPeriods)
            | (Self::InvalidStreamNumber, Self::InvalidStreamNumber)
            | (Self::WindowBase, Self::WindowBase)
            | (Self::WindowIndex, Self::WindowIndex)
            | (Self::WindowAlreadySeen, Self::WindowAlreadySeen) => true,
            _ => false,
        }
    }
}

impl Eq for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Crypto(error) => write!(f, "crypto error: {error}"),
            Self::Format => f.write_str("invalid transport data"),
            Self::PayloadTooLarge => f.write_str("payload exceeds the transport limit"),
            Self::UnexpectedEof => f.write_str("unexpected end of transport stream"),
            Self::UnexpectedRecord => f.write_str("unexpected record"),
            Self::BufferTooSmall => f.write_str("payload buffer is too small"),
            Self::InvalidTransportId => f.write_str("invalid transport identifier"),
            Self::InvalidTimePeriod => f.write_str("invalid time period"),
            Self::InvalidKeyPeriods => f.write_str("invalid transport key periods"),
            Self::InvalidStreamNumber => f.write_str("invalid stream number"),
            Self::WindowBase => f.write_str("invalid reordering window base"),
            Self::WindowIndex => f.write_str("index is outside the reordering window"),
            Self::WindowAlreadySeen => f.write_str("index has already been seen"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}
