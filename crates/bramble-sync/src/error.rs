use std::fmt;

/// Errors from sync identifiers, factories, and record framing.
#[derive(Debug)]
pub enum Error {
    Transport(bramble_transport::Error),
    Crypto(bramble_crypto::Error),
    Format,
    InvalidClientId,
    InvalidId,
    InvalidMessage,
    InvalidTimestamp,
    PayloadTooLarge,
    UnsupportedVersion,
    InvalidOffer,
    InvalidRequest,
    InvalidAck,
    Session,
}

impl From<bramble_transport::Error> for Error {
    fn from(error: bramble_transport::Error) -> Self {
        Self::Transport(error)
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
            (Self::Transport(a), Self::Transport(b)) => a == b,
            (Self::Crypto(a), Self::Crypto(b)) => a == b,
            (Self::Format, Self::Format)
            | (Self::InvalidClientId, Self::InvalidClientId)
            | (Self::InvalidId, Self::InvalidId)
            | (Self::InvalidMessage, Self::InvalidMessage)
            | (Self::InvalidTimestamp, Self::InvalidTimestamp)
            | (Self::PayloadTooLarge, Self::PayloadTooLarge)
            | (Self::UnsupportedVersion, Self::UnsupportedVersion)
            | (Self::InvalidOffer, Self::InvalidOffer)
            | (Self::InvalidRequest, Self::InvalidRequest)
            | (Self::InvalidAck, Self::InvalidAck)
            | (Self::Session, Self::Session) => true,
            _ => false,
        }
    }
}

impl Eq for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "transport error: {error}"),
            Self::Crypto(error) => write!(f, "crypto error: {error}"),
            Self::Format => f.write_str("invalid sync data"),
            Self::InvalidClientId => f.write_str("invalid client identifier"),
            Self::InvalidId => f.write_str("invalid 32-byte identifier"),
            Self::InvalidMessage => f.write_str("invalid message"),
            Self::InvalidTimestamp => f.write_str("invalid message timestamp"),
            Self::PayloadTooLarge => f.write_str("sync payload is too large"),
            Self::UnsupportedVersion => f.write_str("no common sync protocol version"),
            Self::InvalidOffer => f.write_str("invalid sync offer"),
            Self::InvalidRequest => f.write_str("invalid sync request"),
            Self::InvalidAck => f.write_str("invalid sync acknowledgement"),
            Self::Session => f.write_str("sync session failed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Crypto(error) => Some(error),
            _ => None,
        }
    }
}
