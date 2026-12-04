//! Contracts and shared types for the Bramble core.
//!
//! This crate contains the service traits and platform ports that the
//! implementation crate (`bramble-core`) provides. Protocol crates
//! (`bramble-bdf`, `bramble-crypto`, `bramble-transport`, `bramble-sync`)
//! remain the shared wire-format layer.
#![forbid(unsafe_code)]

pub mod clock;
pub mod contact;
pub mod crypto;
pub mod event;
pub mod identity;
pub mod keyagreement;
pub mod random;
pub mod sync;

pub use clock::Clock;
pub use contact::{
    derive_master_key as derive_contact_master_key, prove_ownership, verify_ownership,
    ALICE_PROOF_LABEL, BOB_PROOF_LABEL, MASTER_KEY_LABEL as CONTACT_MASTER_KEY_LABEL, PROOF_LENGTH,
    PROTOCOL_MAJOR_VERSION, PROTOCOL_MINOR_VERSION,
};
pub use crypto::CryptoService;
pub use event::{Event, EventBus, EventListener, Subscription};
pub use identity::{
    Author, AuthorFactory, AuthorId, Identity, IdentityError, IdentityFactory, LocalAuthor,
    AUTHOR_FORMAT_VERSION, AUTHOR_ID_LENGTH, MAX_AUTHOR_NAME_LENGTH,
};
pub use keyagreement::{
    perform as perform_key_agreement, KeyAgreementCrypto, KeyAgreementError, KeyAgreementRole,
    Payload as KeyAgreementPayload, COMMIT_LENGTH as KEY_COMMIT_LENGTH, MASTER_KEY_LABEL,
    PROTOCOL_VERSION as KEY_AGREEMENT_PROTOCOL_VERSION, QR_FORMAT_ID, QR_FORMAT_VERSION,
    SHARED_SECRET_LABEL,
};
pub use random::{RandomError, SecureRandom};
pub use sync::{GroupFactory, MessageFactory};
