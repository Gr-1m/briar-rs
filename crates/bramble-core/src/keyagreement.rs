//! Default BQP crypto backed by the platform `CryptoService`.

use std::sync::Arc;

use bramble_api::crypto::CryptoService;
use bramble_api::keyagreement::{
    ConfirmationContext, KeyAgreementCrypto, KeyAgreementRole, COMMIT_LABEL, COMMIT_LENGTH,
    CONFIRMATION_KEY_LABEL, CONFIRMATION_LENGTH, CONFIRMATION_MAC_LABEL, MASTER_KEY_LABEL,
    PROTOCOL_VERSION, SHARED_SECRET_LABEL,
};
use bramble_crypto::{AgreementKeyPair, AgreementPublicKey, Error, SecretKey};

/// BQP crypto implementation that delegates to a [`CryptoService`].
pub struct DefaultKeyAgreementCrypto {
    crypto: Arc<dyn CryptoService>,
}

impl DefaultKeyAgreementCrypto {
    pub fn new(crypto: Arc<dyn CryptoService>) -> Self {
        Self { crypto }
    }
}

impl KeyAgreementCrypto for DefaultKeyAgreementCrypto {
    fn derive_key_commitment(
        &self,
        public_key: &AgreementPublicKey,
    ) -> Result<[u8; COMMIT_LENGTH], Error> {
        let hash = self.crypto.hash(COMMIT_LABEL, &[public_key.as_bytes()])?;
        let mut commitment = [0u8; COMMIT_LENGTH];
        commitment.copy_from_slice(&hash[..COMMIT_LENGTH]);
        Ok(commitment)
    }

    fn derive_shared_secret(
        &self,
        their_public_key: &AgreementPublicKey,
        our_keypair: &AgreementKeyPair,
        role: KeyAgreementRole,
    ) -> Result<SecretKey, Error> {
        let version = [PROTOCOL_VERSION];
        let our_public = our_keypair.public_key().as_bytes();
        let their_public = their_public_key.as_bytes();
        let inputs: [&[u8]; 3] = if role.is_alice() {
            [&version, our_public, their_public]
        } else {
            [&version, their_public, our_public]
        };
        self.crypto.derive_shared_secret(
            SHARED_SECRET_LABEL,
            their_public_key,
            our_keypair,
            &inputs,
        )
    }

    fn derive_confirmation_record(
        &self,
        context: &ConfirmationContext<'_>,
    ) -> Result<[u8; CONFIRMATION_LENGTH], Error> {
        let confirmation_key =
            self.crypto
                .derive_key(CONFIRMATION_KEY_LABEL, context.shared_secret, &[])?;
        let (alice_payload, alice_public, bob_payload, bob_public) = if context.role.is_alice() {
            (
                context.our_payload,
                context.our_keypair.public_key().as_bytes(),
                context.their_payload,
                context.their_public_key.as_bytes(),
            )
        } else {
            (
                context.their_payload,
                context.their_public_key.as_bytes(),
                context.our_payload,
                context.our_keypair.public_key().as_bytes(),
            )
        };
        let inputs: [&[u8]; 4] = if context.alice_record {
            [alice_payload, alice_public, bob_payload, bob_public]
        } else {
            [bob_payload, bob_public, alice_payload, alice_public]
        };
        self.crypto
            .mac(CONFIRMATION_MAC_LABEL, &confirmation_key, &inputs)
    }

    fn derive_master_key(&self, shared_secret: &SecretKey) -> Result<SecretKey, Error> {
        self.crypto.derive_key(MASTER_KEY_LABEL, shared_secret, &[])
    }
}
