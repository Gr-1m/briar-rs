use std::hash::{Hash, Hasher};

use crate::constants::{
    MAX_MESSAGE_BODY_LENGTH, MAX_MESSAGE_LENGTH, MESSAGE_FORMAT_VERSION, MESSAGE_HEADER_LENGTH,
};
use crate::error::Error;
use crate::ids::{GroupId, MessageId};

/// A sync message.
#[derive(Clone, Debug)]
pub struct Message {
    id: MessageId,
    group_id: GroupId,
    timestamp: u64,
    body: Vec<u8>,
}

impl Message {
    pub const FORMAT_VERSION: u8 = MESSAGE_FORMAT_VERSION;

    pub fn new(
        id: MessageId,
        group_id: GroupId,
        timestamp: u64,
        body: Vec<u8>,
    ) -> Result<Self, Error> {
        if body.is_empty() || body.len() > MAX_MESSAGE_BODY_LENGTH {
            return Err(Error::InvalidMessage);
        }
        if timestamp > i64::MAX as u64 {
            return Err(Error::InvalidTimestamp);
        }
        Ok(Self {
            id,
            group_id,
            timestamp,
            body,
        })
    }

    pub fn id(&self) -> &MessageId {
        &self.id
    }

    pub fn group_id(&self) -> &GroupId {
        &self.group_id
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn raw_length(&self) -> usize {
        MESSAGE_HEADER_LENGTH + self.body.len()
    }
}

impl PartialEq for Message {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Message {}

impl Hash for Message {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// Creates messages and their identifiers, and converts to/from the raw
/// wire representation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MessageFactory;

impl MessageFactory {
    pub const fn new() -> Self {
        Self
    }

    pub fn create_message(
        &self,
        group_id: &GroupId,
        timestamp: u64,
        body: &[u8],
    ) -> Result<Message, Error> {
        if body.is_empty() || body.len() > MAX_MESSAGE_BODY_LENGTH {
            return Err(Error::InvalidMessage);
        }
        if timestamp > i64::MAX as u64 {
            return Err(Error::InvalidTimestamp);
        }
        let root_hash =
            bramble_crypto::hash(MessageId::BLOCK_LABEL, &[&[Message::FORMAT_VERSION], body])?;
        let timestamp_bytes = timestamp.to_be_bytes();
        let id_hash = bramble_crypto::hash(
            MessageId::ID_LABEL,
            &[
                &[Message::FORMAT_VERSION],
                group_id.as_bytes(),
                &timestamp_bytes,
                &root_hash,
            ],
        )?;
        Message::new(
            MessageId::from_bytes(id_hash),
            *group_id,
            timestamp,
            body.to_vec(),
        )
    }

    pub fn create_message_from_raw(&self, raw: &[u8]) -> Result<Message, Error> {
        if raw.len() <= MESSAGE_HEADER_LENGTH || raw.len() > MAX_MESSAGE_LENGTH {
            return Err(Error::InvalidMessage);
        }
        let group_id = GroupId::from_slice(&raw[..32])?;
        let timestamp = u64::from_be_bytes(raw[32..40].try_into().unwrap());
        if timestamp > i64::MAX as u64 {
            return Err(Error::InvalidTimestamp);
        }
        let body = raw[MESSAGE_HEADER_LENGTH..].to_vec();
        self.create_message(&group_id, timestamp, &body)
    }

    pub fn raw_message(&self, message: &Message) -> Vec<u8> {
        let body = message.body();
        let mut raw = Vec::with_capacity(MESSAGE_HEADER_LENGTH + body.len());
        raw.extend_from_slice(message.group_id().as_bytes());
        raw.extend_from_slice(&message.timestamp().to_be_bytes());
        raw.extend_from_slice(body);
        raw
    }
}
