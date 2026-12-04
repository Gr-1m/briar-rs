use std::fmt;

/// Errors returned by the platform-independent Briar client contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BriarError {
    InvalidArgument(String),
    NotRunning,
    AlreadyRunning,
    NotFound,
    Conflict(String),
    Unsupported(String),
    Storage(String),
    Internal(String),
}

impl fmt::Display for BriarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::NotRunning => f.write_str("client is not running"),
            Self::AlreadyRunning => f.write_str("client is already running"),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict(message) => write!(f, "conflict: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported: {message}"),
            Self::Storage(message) => write!(f, "storage error: {message}"),
            Self::Internal(message) => write!(f, "internal error: {message}"),
        }
    }
}

impl std::error::Error for BriarError {}
