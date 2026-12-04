//! Bramble sync protocol types, identifiers, and record framing.
//!
//! This crate implements the pure sync wire layer used by `bramble-core`:
//! message/group identifiers and factories, sync record types, and the
//! sync record reader/writer. The DB-backed sync sessions and validation
//! manager are intentionally out of scope.
#![forbid(unsafe_code)]

pub mod constants;
pub mod error;
pub mod group;
pub mod ids;
pub mod message;
pub mod reader;
pub mod records;
pub mod session;
pub mod writer;

pub use constants::*;
pub use error::Error;
pub use group::{Group, GroupFactory};
pub use ids::{ClientId, GroupId, MessageId, MAX_CLIENT_ID_LENGTH};
pub use message::{Message, MessageFactory};
pub use reader::SyncRecordReader;
pub use records::{record_types, Ack, Offer, Priority, Request, Versions};
pub use session::{run_duplex_session, SyncSessionResult};
pub use writer::SyncRecordWriter;
