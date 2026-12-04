/// The current sync protocol version.
pub const PROTOCOL_VERSION: u8 = 0;
/// Versions supported by this implementation.
pub const SUPPORTED_VERSIONS: &[u8] = &[PROTOCOL_VERSION];

pub const GROUP_FORMAT_VERSION: u8 = 1;
pub const MESSAGE_FORMAT_VERSION: u8 = 1;

pub const UNIQUE_ID_LENGTH: usize = 32;
pub const MAX_GROUP_DESCRIPTOR_LENGTH: usize = 16 * 1024;
pub const MESSAGE_HEADER_LENGTH: usize = UNIQUE_ID_LENGTH + 8;
pub const MAX_MESSAGE_BODY_LENGTH: usize = 32 * 1024;
pub const MAX_MESSAGE_LENGTH: usize = MESSAGE_HEADER_LENGTH + MAX_MESSAGE_BODY_LENGTH;
pub const MAX_MESSAGE_IDS: usize =
    bramble_transport::record::MAX_RECORD_PAYLOAD_BYTES / UNIQUE_ID_LENGTH;
pub const MAX_SUPPORTED_VERSIONS: usize = 10;
pub const PRIORITY_NONCE_BYTES: usize = 16;
pub const MAX_TRANSPORT_LATENCY: u64 = 365 * 24 * 60 * 60 * 1000;
