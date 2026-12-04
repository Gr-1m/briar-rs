use bramble_api::{
    Author, AuthorFactory, AuthorId, Identity, IdentityError, IdentityFactory, LocalAuthor,
    AUTHOR_FORMAT_VERSION,
};
use bramble_crypto::{AgreementKeyPair, SignatureKeyPair, SignaturePublicKey};

/// Author factory implementing Bramble's author ID derivation.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultAuthorFactory;

impl DefaultAuthorFactory {
    pub const fn new() -> Self {
        Self
    }

    pub fn author_id(
        &self,
        name: &str,
        public_key: &SignaturePublicKey,
    ) -> Result<AuthorId, IdentityError> {
        let version = AUTHOR_FORMAT_VERSION.to_be_bytes();
        let id = bramble_crypto::hash(
            AuthorId::LABEL,
            &[&version, name.as_bytes(), public_key.as_bytes()],
        )
        .map_err(IdentityError::Crypto)?;
        Ok(AuthorId::from_bytes(id))
    }
}

impl AuthorFactory for DefaultAuthorFactory {
    fn create_author(
        &self,
        name: &str,
        public_key: SignaturePublicKey,
    ) -> Result<Author, IdentityError> {
        let id = self.author_id(name, &public_key)?;
        Author::new(id, AUTHOR_FORMAT_VERSION, name, public_key)
    }

    fn create_local_author(&self, name: &str) -> Result<LocalAuthor, IdentityError> {
        let keypair = SignatureKeyPair::generate().map_err(IdentityError::Crypto)?;
        let author = self.create_author(name, *keypair.public_key())?;
        LocalAuthor::new(author, keypair)
    }
}

/// Creates local identities with signature and handshake key pairs.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultIdentityFactory;

impl DefaultIdentityFactory {
    pub const fn new() -> Self {
        Self
    }
}

impl IdentityFactory for DefaultIdentityFactory {
    fn create_identity(&self, name: &str, created_at: u64) -> Result<Identity, IdentityError> {
        let local_author = DefaultAuthorFactory::new().create_local_author(name)?;
        let handshake_keypair = AgreementKeyPair::generate().map_err(IdentityError::Crypto)?;
        Ok(Identity::new(local_author, handshake_keypair, created_at))
    }
}
