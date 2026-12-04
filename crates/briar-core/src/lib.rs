//! In-memory reference implementation of the `briar-api` UI contract.
//!
//! This is the first vertical slice: local identity, contacts, conversations,
//! and text messages use the real Bramble author/group/message formats, with
//! an in-memory store and event bus. Network sync, persistence, attachments,
//! blogs, forums, groups, and introductions will be wired in later phases.
#![forbid(unsafe_code)]

mod core;
mod feed;
mod introduction;
mod storage;
mod storage_relational;

pub use core::{InMemoryBriar, LanHandshakeParams};
