use crate::constants::PRIORITY_NONCE_BYTES;
use crate::ids::MessageId;

/// Record type bytes for the sync protocol.
pub mod record_types {
    pub const ACK: u8 = 0;
    pub const MESSAGE: u8 = 1;
    pub const OFFER: u8 = 2;
    pub const REQUEST: u8 = 3;
    pub const VERSIONS: u8 = 4;
    pub const PRIORITY: u8 = 5;
}

/// A record acknowledging messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    message_ids: Vec<MessageId>,
}

impl Ack {
    pub fn new(message_ids: Vec<MessageId>) -> Self {
        Self { message_ids }
    }

    pub fn message_ids(&self) -> &[MessageId] {
        &self.message_ids
    }
}

/// A record offering messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    message_ids: Vec<MessageId>,
}

impl Offer {
    pub fn new(message_ids: Vec<MessageId>) -> Self {
        Self { message_ids }
    }

    pub fn message_ids(&self) -> &[MessageId] {
        &self.message_ids
    }
}

/// A record requesting messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    message_ids: Vec<MessageId>,
}

impl Request {
    pub fn new(message_ids: Vec<MessageId>) -> Self {
        Self { message_ids }
    }

    pub fn message_ids(&self) -> &[MessageId] {
        &self.message_ids
    }
}

/// A record advertising supported sync versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Versions {
    supported_versions: Vec<u8>,
}

impl Versions {
    pub fn new(supported_versions: Vec<u8>) -> Self {
        Self { supported_versions }
    }

    pub fn supported_versions(&self) -> &[u8] {
        &self.supported_versions
    }
}

/// A record carrying the nonce used to choose between redundant sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    nonce: [u8; PRIORITY_NONCE_BYTES],
}

impl Priority {
    pub fn new(nonce: [u8; PRIORITY_NONCE_BYTES]) -> Self {
        Self { nonce }
    }

    pub fn nonce(&self) -> &[u8; PRIORITY_NONCE_BYTES] {
        &self.nonce
    }
}
