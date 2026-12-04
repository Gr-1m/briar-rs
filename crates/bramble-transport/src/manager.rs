//! Transport stream allocation and time-period rotation.

use bramble_crypto::{generate_secret_key, generate_unique_id, SecretKey};

use crate::error::Error;
use crate::keys::{
    encode_tag, update_transport_keys, IncomingKeys, OutgoingKeys, TransportId, TransportKeys,
    PROTOCOL_VERSION, TAG_LENGTH,
};
use crate::stream::STREAM_HEADER_NONCE_LENGTH;

/// Everything needed to construct one outgoing encrypted stream.
pub struct StreamContext {
    pub stream_number: u64,
    pub tag: [u8; TAG_LENGTH],
    pub stream_header_nonce: [u8; STREAM_HEADER_NONCE_LENGTH],
    pub header_key: SecretKey,
    pub frame_key: SecretKey,
}

/// Allocates outgoing stream numbers for one contact/transport and rotates
/// the underlying transport keys when the time period advances.
pub struct TransportManager {
    keys: TransportKeys,
    next_stream_number: u64,
}

impl TransportManager {
    pub fn new(keys: TransportKeys) -> Self {
        let next_stream_number = keys.current_outgoing_keys().stream_counter();
        Self {
            keys,
            next_stream_number,
        }
    }

    pub fn transport_id(&self) -> &TransportId {
        self.keys.transport_id()
    }

    pub fn time_period(&self) -> i64 {
        self.keys.time_period()
    }

    pub fn is_handshake_mode(&self) -> bool {
        self.keys.is_handshake_mode()
    }

    pub fn is_alice(&self) -> Option<bool> {
        self.keys.is_alice()
    }

    pub fn current_incoming_keys(&self) -> &IncomingKeys {
        self.keys.current_incoming_keys()
    }

    pub fn current_outgoing_keys(&self) -> &OutgoingKeys {
        self.keys.current_outgoing_keys()
    }

    /// Allocates the next outgoing stream and exposes the tag/header/frame
    /// material needed by the stream encrypter.
    pub fn next_outgoing_stream(&mut self) -> Result<StreamContext, Error> {
        if self.next_stream_number > u32::MAX as u64 {
            return Err(Error::InvalidStreamNumber);
        }
        let keys = self.keys.current_outgoing_keys();
        let tag = encode_tag(keys.tag_key(), PROTOCOL_VERSION, self.next_stream_number)?;
        let header_key = SecretKey::new(*keys.header_key().as_bytes());
        let frame_key = generate_secret_key()?;
        let nonce_bytes = generate_unique_id()?;
        let stream_header_nonce: [u8; STREAM_HEADER_NONCE_LENGTH] = nonce_bytes
            [..STREAM_HEADER_NONCE_LENGTH]
            .try_into()
            .unwrap();
        let context = StreamContext {
            stream_number: self.next_stream_number,
            tag,
            stream_header_nonce,
            header_key,
            frame_key,
        };
        self.next_stream_number = self
            .next_stream_number
            .checked_add(1)
            .ok_or(Error::InvalidStreamNumber)?;
        Ok(context)
    }

    /// Moves the manager to a later time period. Consumes the old manager so
    /// the non-Clone secret key material is moved rather than copied.
    pub fn rotate(self, time_period: i64) -> Result<Self, Error> {
        let keys = update_transport_keys(self.keys, time_period)?;
        Ok(Self::new(keys))
    }
}

/// Creates a manager for an existing contact in rotation mode.
pub fn rotation_manager(
    transport_id: TransportId,
    root_key: &SecretKey,
    time_period: i64,
    alice: bool,
    active: bool,
) -> Result<TransportManager, Error> {
    let keys =
        crate::keys::derive_rotation_keys(&transport_id, root_key, time_period, alice, active)?;
    Ok(TransportManager::new(keys))
}

/// Creates a manager for a pending contact in handshake mode.
pub fn handshake_manager(
    transport_id: TransportId,
    root_key: &SecretKey,
    time_period: i64,
    alice: bool,
) -> Result<TransportManager, Error> {
    let keys = crate::keys::derive_handshake_keys(&transport_id, root_key, time_period, alice)?;
    Ok(TransportManager::new(keys))
}
