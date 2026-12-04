use bramble_api::CryptoService;
use bramble_crypto::{
    derive_key, derive_shared_secret, generate_secret_key, generate_unique_id, hash, mac, sign,
    verify_mac, verify_signature, AgreementKeyPair, AgreementPublicKey, Error as CryptoError,
    SecretKey, Signature, SignatureKeyPair, SignaturePublicKey,
};

/// Cryptographic service backed by `bramble-crypto`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultCrypto;

impl CryptoService for DefaultCrypto {
    fn generate_signature_keypair(&self) -> Result<SignatureKeyPair, CryptoError> {
        SignatureKeyPair::generate()
    }

    fn generate_agreement_keypair(&self) -> Result<AgreementKeyPair, CryptoError> {
        AgreementKeyPair::generate()
    }

    fn generate_secret_key(&self) -> Result<SecretKey, CryptoError> {
        generate_secret_key()
    }

    fn generate_unique_id(&self) -> Result<[u8; 32], CryptoError> {
        generate_unique_id()
    }

    fn hash(&self, label: &str, inputs: &[&[u8]]) -> Result<[u8; 32], CryptoError> {
        hash(label, inputs)
    }

    fn mac(&self, label: &str, key: &SecretKey, inputs: &[&[u8]]) -> Result<[u8; 32], CryptoError> {
        mac(label, key, inputs)
    }

    fn derive_key(
        &self,
        label: &str,
        key: &SecretKey,
        inputs: &[&[u8]],
    ) -> Result<SecretKey, CryptoError> {
        derive_key(label, key, inputs)
    }

    fn verify_mac(
        &self,
        mac: &[u8],
        label: &str,
        key: &SecretKey,
        inputs: &[&[u8]],
    ) -> Result<bool, CryptoError> {
        verify_mac(mac, label, key, inputs)
    }

    fn sign(
        &self,
        label: &str,
        message: &[u8],
        keypair: &SignatureKeyPair,
    ) -> Result<Signature, CryptoError> {
        sign(label, message, keypair)
    }

    fn verify_signature(
        &self,
        signature: &Signature,
        label: &str,
        message: &[u8],
        public_key: &SignaturePublicKey,
    ) -> Result<bool, CryptoError> {
        verify_signature(signature, label, message, public_key)
    }

    fn derive_shared_secret(
        &self,
        label: &str,
        their_public_key: &AgreementPublicKey,
        our_keypair: &AgreementKeyPair,
        inputs: &[&[u8]],
    ) -> Result<SecretKey, CryptoError> {
        derive_shared_secret(label, their_public_key, our_keypair, inputs)
    }
}
