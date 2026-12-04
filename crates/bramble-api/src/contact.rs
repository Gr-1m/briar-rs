//! Contact-handshake (BHP) key derivation and ownership proofs.
//!
//! BQP runs first over the rendezvous connection. The BHP then binds the
//! static identity handshake keys to fresh ephemeral keys, producing the
//! master key used by the contact exchange. This module implements the pure
//! crypto; record framing and the exchange itself live in the core.

use bramble_crypto::{
    derive_shared_secret_2dh, mac, verify_mac, AgreementKeyPair, AgreementPublicKey,
    Error as CryptoError, SecretKey,
};

pub const PROTOCOL_MAJOR_VERSION: u8 = 0;
pub const PROTOCOL_MINOR_VERSION: u8 = 1;
pub const MASTER_KEY_LABEL: &str = "org.briarproject.bramble.handshake/MASTER_KEY_0_1";
pub const ALICE_PROOF_LABEL: &str = "org.briarproject.bramble.handshake/ALICE_PROOF";
pub const BOB_PROOF_LABEL: &str = "org.briarproject.bramble.handshake/BOB_PROOF";
pub const PROOF_LENGTH: usize = 32;
pub const RECORD_EPHEMERAL_PUBLIC_KEY: u8 = 0;
pub const RECORD_PROOF_OF_OWNERSHIP: u8 = 1;
pub const RECORD_MINOR_VERSION: u8 = 2;
pub const MAX_RECORD_PAYLOAD_BYTES: usize = 48 * 1024;

pub const CONTACT_EXCHANGE_PROTOCOL_VERSION: u8 = 1;
pub const CONTACT_INFO_RECORD_TYPE: u8 = 0;
pub const ALICE_HEADER_KEY_LABEL: &str = "org.briarproject.bramble.contact/ALICE_HEADER_KEY";
pub const BOB_HEADER_KEY_LABEL: &str = "org.briarproject.bramble.contact/BOB_HEADER_KEY";
pub const ALICE_NONCE_LABEL: &str = "org.briarproject.bramble.contact/ALICE_NONCE";
pub const BOB_NONCE_LABEL: &str = "org.briarproject.bramble.contact/BOB_NONCE";
pub const CONTACT_EXCHANGE_SIGNING_LABEL: &str = "org.briarproject.briar.contact/EXCHANGE";

/// Derives the BHP master key from both parties' static and ephemeral
/// agreement keys. The public-key ordering in the hash inputs is role-bound,
/// so Alice and Bob must pass the same `alice` value they use for the
/// transport/rendezvous role.
pub fn derive_master_key(
    their_static_public_key: &AgreementPublicKey,
    their_ephemeral_public_key: &AgreementPublicKey,
    our_static_keypair: &AgreementKeyPair,
    our_ephemeral_keypair: &AgreementKeyPair,
    alice: bool,
) -> Result<SecretKey, CryptoError> {
    let our_static = our_static_keypair.public_key().as_bytes();
    let our_ephemeral = our_ephemeral_keypair.public_key().as_bytes();
    let their_static = their_static_public_key.as_bytes();
    let their_ephemeral = their_ephemeral_public_key.as_bytes();
    let inputs: [&[u8]; 4] = if alice {
        [our_static, their_static, our_ephemeral, their_ephemeral]
    } else {
        [their_static, our_static, their_ephemeral, our_ephemeral]
    };
    derive_shared_secret_2dh(
        MASTER_KEY_LABEL,
        their_static_public_key,
        their_ephemeral_public_key,
        our_static_keypair,
        our_ephemeral_keypair,
        alice,
        &inputs,
    )
}

/// Produces a party's proof of ownership over the BHP master key.
pub fn prove_ownership(
    master_key: &SecretKey,
    alice: bool,
) -> Result<[u8; PROOF_LENGTH], CryptoError> {
    let label = if alice {
        ALICE_PROOF_LABEL
    } else {
        BOB_PROOF_LABEL
    };
    mac(label, master_key, &[])
}

/// Verifies a peer's proof of ownership in constant time.
pub fn verify_ownership(
    proof: &[u8],
    master_key: &SecretKey,
    alice: bool,
) -> Result<bool, CryptoError> {
    let label = if alice {
        ALICE_PROOF_LABEL
    } else {
        BOB_PROOF_LABEL
    };
    verify_mac(proof, label, master_key, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_are_role_bound() {
        let master_key = SecretKey::new([42u8; 32]);
        let alice_proof = prove_ownership(&master_key, true).unwrap();
        let bob_proof = prove_ownership(&master_key, false).unwrap();
        assert_ne!(alice_proof, bob_proof);
        assert!(verify_ownership(&alice_proof, &master_key, true).unwrap());
        assert!(!verify_ownership(&alice_proof, &master_key, false).unwrap());
        assert!(verify_ownership(&bob_proof, &master_key, false).unwrap());
        assert!(!verify_ownership(&bob_proof, &master_key, true).unwrap());
    }

    #[test]
    fn tampered_proofs_are_rejected() {
        let master_key = SecretKey::new([7u8; 32]);
        let mut proof = prove_ownership(&master_key, true).unwrap();
        proof[0] ^= 1;
        assert!(!verify_ownership(&proof, &master_key, true).unwrap());
        assert!(!verify_ownership(&proof[..31], &master_key, true).unwrap());
    }
}
