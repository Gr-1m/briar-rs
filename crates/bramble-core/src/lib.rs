//! Platform-independent implementations of the `bramble-api` contracts.
#![forbid(unsafe_code)]

pub mod clock;
pub mod contact;
pub mod contact_exchange;
pub mod core;
pub mod crypto;
pub mod event;
pub mod identity;
pub mod keyagreement;
pub mod random;
pub mod sync;

pub use contact::{
    derive_contact_transport_keys, perform_bhp, BhpError, BhpResult, ContactTransportKeys,
};
pub use core::BrambleCore;
pub use keyagreement::DefaultKeyAgreementCrypto;
