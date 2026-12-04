use std::fmt;
use std::hash::{Hash, Hasher};

use bramble_crypto::{AgreementKeyPair, SignatureKeyPair, SignaturePublicKey};

pub const AUTHOR_FORMAT_VERSION: u32 = 1;
pub const MAX_AUTHOR_NAME_LENGTH: usize = 50;
pub const AUTHOR_ID_LENGTH: usize = 32;

/// Errors while constructing author or identity objects.
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityError {
    InvalidName,
    InvalidId,
    InvalidPublicKey,
    KeyMismatch,
    Crypto(bramble_crypto::Error),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("author name must be 1..=50 UTF-8 bytes"),
            Self::InvalidId => f.write_str("author ID must be 32 bytes"),
            Self::InvalidPublicKey => f.write_str("invalid signature public key"),
            Self::KeyMismatch => f.write_str("public key does not match the key pair"),
            Self::Crypto(error) => write!(f, "crypto error: {error}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// A 32-byte author identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuthorId([u8; 32]);

impl AuthorId {
    pub const LABEL: &'static str = "org.briarproject.bramble/AUTHOR_ID";

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| IdentityError::InvalidId)?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A remote or local pseudonym.
#[derive(Clone, Debug)]
pub struct Author {
    id: AuthorId,
    format_version: u32,
    name: String,
    public_key: SignaturePublicKey,
}

impl Author {
    pub fn new(
        id: AuthorId,
        format_version: u32,
        name: impl Into<String>,
        public_key: SignaturePublicKey,
    ) -> Result<Self, IdentityError> {
        let name = name.into();
        let name_len = name.len();
        if name_len == 0 || name_len > MAX_AUTHOR_NAME_LENGTH {
            return Err(IdentityError::InvalidName);
        }
        Ok(Self {
            id,
            format_version,
            name,
            public_key,
        })
    }

    pub fn id(&self) -> &AuthorId {
        &self.id
    }

    pub fn format_version(&self) -> u32 {
        self.format_version
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn public_key(&self) -> &SignaturePublicKey {
        &self.public_key
    }
}

impl PartialEq for Author {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Author {}

impl Hash for Author {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// A local pseudonym with its signing key pair.
pub struct LocalAuthor {
    author: Author,
    keypair: SignatureKeyPair,
}

impl LocalAuthor {
    pub fn new(author: Author, keypair: SignatureKeyPair) -> Result<Self, IdentityError> {
        if author.public_key() != keypair.public_key() {
            return Err(IdentityError::KeyMismatch);
        }
        Ok(Self { author, keypair })
    }

    pub fn author(&self) -> &Author {
        &self.author
    }

    pub fn keypair(&self) -> &SignatureKeyPair {
        &self.keypair
    }

    pub fn into_parts(self) -> (Author, SignatureKeyPair) {
        (self.author, self.keypair)
    }
}

/// A local identity, including the agreement key pair used for handshakes.
pub struct Identity {
    local_author: LocalAuthor,
    handshake_keypair: AgreementKeyPair,
    created_at: u64,
}

impl Identity {
    pub fn new(
        local_author: LocalAuthor,
        handshake_keypair: AgreementKeyPair,
        created_at: u64,
    ) -> Self {
        Self {
            local_author,
            handshake_keypair,
            created_at,
        }
    }

    pub fn local_author(&self) -> &LocalAuthor {
        &self.local_author
    }

    pub fn author(&self) -> &Author {
        self.local_author.author()
    }

    pub fn handshake_keypair(&self) -> &AgreementKeyPair {
        &self.handshake_keypair
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }
}

/// Constructs author IDs and local key pairs.
pub trait AuthorFactory: Send + Sync {
    fn create_author(
        &self,
        name: &str,
        public_key: SignaturePublicKey,
    ) -> Result<Author, IdentityError>;

    fn create_local_author(&self, name: &str) -> Result<LocalAuthor, IdentityError>;
}

/// Creates a complete local identity.
pub trait IdentityFactory: Send + Sync {
    fn create_identity(&self, name: &str, created_at: u64) -> Result<Identity, IdentityError>;
}
