use bramble_crypto::{
    AgreementKeyPair, AgreementPublicKey, Error as CryptoError, SecretKey, Signature,
    SignatureKeyPair, SignaturePublicKey,
};

/// Core cryptographic operations used by the application layer.
pub trait CryptoService: Send + Sync {
    fn generate_signature_keypair(&self) -> Result<SignatureKeyPair, CryptoError>;
    fn generate_agreement_keypair(&self) -> Result<AgreementKeyPair, CryptoError>;
    fn generate_secret_key(&self) -> Result<SecretKey, CryptoError>;
    fn generate_unique_id(&self) -> Result<[u8; 32], CryptoError>;

    fn hash(&self, label: &str, inputs: &[&[u8]]) -> Result<[u8; 32], CryptoError>;
    fn mac(&self, label: &str, key: &SecretKey, inputs: &[&[u8]]) -> Result<[u8; 32], CryptoError>;
    fn derive_key(
        &self,
        label: &str,
        key: &SecretKey,
        inputs: &[&[u8]],
    ) -> Result<SecretKey, CryptoError>;
    fn verify_mac(
        &self,
        mac: &[u8],
        label: &str,
        key: &SecretKey,
        inputs: &[&[u8]],
    ) -> Result<bool, CryptoError>;

    fn sign(
        &self,
        label: &str,
        message: &[u8],
        keypair: &SignatureKeyPair,
    ) -> Result<Signature, CryptoError>;
    fn verify_signature(
        &self,
        signature: &Signature,
        label: &str,
        message: &[u8],
        public_key: &SignaturePublicKey,
    ) -> Result<bool, CryptoError>;

    fn derive_shared_secret(
        &self,
        label: &str,
        their_public_key: &AgreementPublicKey,
        our_keypair: &AgreementKeyPair,
        inputs: &[&[u8]],
    ) -> Result<SecretKey, CryptoError>;
}
