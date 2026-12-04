use std::fmt;
use std::io;

/// A violation of the BDF encoding rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// The input ended in the middle of a value.
    UnexpectedEof,
    /// A type byte is unknown, or a type byte appeared where it is not valid.
    InvalidType,
    /// A length prefix was negative, or too large for the format.
    InvalidLength,
    /// A string or raw value exceeded the reader's buffer limit.
    BufferTooLarge,
    /// A string was not valid UTF-8.
    InvalidUtf8,
    /// An integer was encoded with a wider type than necessary.
    NonCanonicalInteger,
    /// Dictionary keys were not unique and sorted in Java string order.
    NonCanonicalDictionary,
    /// A list or dictionary exceeded the reader's nesting limit.
    NestedTooDeep,
    /// Values remained after the first value in a `decode_exact` call.
    TrailingData,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnexpectedEof => "unexpected end of BDF input",
            Self::InvalidType => "invalid BDF type byte",
            Self::InvalidLength => "invalid BDF length",
            Self::BufferTooLarge => "BDF value exceeds the buffer limit",
            Self::InvalidUtf8 => "BDF string is not valid UTF-8",
            Self::NonCanonicalInteger => "BDF integer is not minimally encoded",
            Self::NonCanonicalDictionary => "BDF dictionary keys are not unique and sorted",
            Self::NestedTooDeep => "BDF value is nested too deeply",
            Self::TrailingData => "trailing data after BDF value",
        };
        f.write_str(message)
    }
}

/// An I/O or format error while reading or writing BDF.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Format(FormatError),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Format(FormatError::UnexpectedEof)
        } else {
            Self::Io(error)
        }
    }
}

impl From<FormatError> for Error {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Format(a), Self::Format(b)) => a == b,
            (Self::Io(a), Self::Io(b)) => {
                a.kind() == b.kind() && a.raw_os_error() == b.raw_os_error()
            }
            _ => false,
        }
    }
}

impl Eq for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Format(e) => write!(f, "BDF format error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Format(_) => None,
        }
    }
}
