use std::sync::Arc;

use bramble_api::{
    AuthorFactory, Clock, CryptoService, EventBus, GroupFactory, IdentityFactory, MessageFactory,
    SecureRandom,
};

use crate::clock::SystemClock;
use crate::crypto::DefaultCrypto;
use crate::event::BroadcastEventBus;
use crate::identity::{DefaultAuthorFactory, DefaultIdentityFactory};
use crate::random::OsRandom;
use crate::sync::{DefaultGroupFactory, DefaultMessageFactory};

/// The composition root for the platform-independent Bramble core.
#[derive(Clone)]
pub struct BrambleCore {
    clock: Arc<dyn Clock>,
    random: Arc<dyn SecureRandom>,
    crypto: Arc<dyn CryptoService>,
    authors: Arc<dyn AuthorFactory>,
    identities: Arc<dyn IdentityFactory>,
    messages: Arc<dyn MessageFactory>,
    groups: Arc<dyn GroupFactory>,
    events: Arc<dyn EventBus>,
}

impl BrambleCore {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Creates the default core with a caller-supplied clock, for tests and
    /// platform adapters that need deterministic time.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            random: Arc::new(OsRandom),
            crypto: Arc::new(DefaultCrypto),
            authors: Arc::new(DefaultAuthorFactory),
            identities: Arc::new(DefaultIdentityFactory),
            messages: Arc::new(DefaultMessageFactory),
            groups: Arc::new(DefaultGroupFactory),
            events: Arc::new(BroadcastEventBus::new()),
        }
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn random(&self) -> &Arc<dyn SecureRandom> {
        &self.random
    }

    pub fn crypto(&self) -> &Arc<dyn CryptoService> {
        &self.crypto
    }

    pub fn authors(&self) -> &Arc<dyn AuthorFactory> {
        &self.authors
    }

    pub fn identities(&self) -> &Arc<dyn IdentityFactory> {
        &self.identities
    }

    pub fn messages(&self) -> &Arc<dyn MessageFactory> {
        &self.messages
    }

    pub fn groups(&self) -> &Arc<dyn GroupFactory> {
        &self.groups
    }

    pub fn events(&self) -> &Arc<dyn EventBus> {
        &self.events
    }
}

impl Default for BrambleCore {
    fn default() -> Self {
        Self::new()
    }
}
