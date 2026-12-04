use std::cmp::Ordering;
use std::fmt;

use crate::error::Error;

/// Maximum length of a client identifier in UTF-8 bytes.
pub const MAX_CLIENT_ID_LENGTH: usize = 100;

/// A namespaced sync client identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(String);

impl ClientId {
    pub fn new(id: impl Into<String>) -> Result<Self, Error> {
        let id = id.into();
        let length = id.len();
        if length == 0 || length > MAX_CLIENT_ID_LENGTH {
            return Err(Error::InvalidClientId);
        }
        Ok(Self(id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl PartialOrd for ClientId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ClientId {
    fn cmp(&self, other: &Self) -> Ordering {
        // Java String.compareTo compares UTF-16 code units.
        self.0.encode_utf16().cmp(other.0.encode_utf16())
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

macro_rules! unique_id {
    ($name:ident, $label_name:ident, $label:expr) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 32]);

        impl $name {
            pub const LENGTH: usize = 32;
            pub const $label_name: &'static str = $label;

            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidId)?;
                Ok(Self(bytes))
            }

            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }
    };
}

unique_id!(GroupId, LABEL, "org.briarproject.bramble/GROUP_ID");
unique_id!(MessageId, ID_LABEL, "org.briarproject.bramble/MESSAGE_ID");

impl MessageId {
    pub const BLOCK_LABEL: &'static str = "org.briarproject.bramble/MESSAGE_BLOCK";
}
