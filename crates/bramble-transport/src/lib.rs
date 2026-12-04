//! Bramble transport framing, streams, and transport key derivation.
//!
//! This crate implements the pure protocol layers used by `bramble-core`:
//! record framing, XSalsa20-Poly1305 transport streams, BTP key derivation and
//! rotation, tag encoding, and the reordering window. The DB-backed key
//! manager and transport plugins are intentionally out of scope.
#![forbid(unsafe_code)]

pub mod error;
pub mod keys;
pub mod manager;
pub mod record;
pub mod reorder;
pub mod stream;

pub use bramble_crypto::{AgreementKeyPair, AgreementPublicKey, SecretKey};
pub use error::Error;
