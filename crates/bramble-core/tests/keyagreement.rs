use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use bramble_api::keyagreement::{
    perform, KeyAgreementCrypto, KeyAgreementError, KeyAgreementRole, Payload, COMMIT_LENGTH,
};
use bramble_core::crypto::DefaultCrypto;
use bramble_core::keyagreement::DefaultKeyAgreementCrypto;
use bramble_crypto::AgreementKeyPair;

fn crypto() -> Arc<dyn KeyAgreementCrypto> {
    Arc::new(DefaultKeyAgreementCrypto::new(Arc::new(DefaultCrypto)))
}

fn payload_for(keypair: &AgreementKeyPair, crypto: &dyn KeyAgreementCrypto) -> Payload {
    let commitment = crypto.derive_key_commitment(keypair.public_key()).unwrap();
    Payload::new(commitment, Vec::new()).unwrap()
}

#[test]
fn bqp_derives_the_same_master_key() {
    let crypto = crypto();
    let alice_keypair = AgreementKeyPair::generate().unwrap();
    let bob_keypair = AgreementKeyPair::generate().unwrap();
    let alice_payload = payload_for(&alice_keypair, crypto.as_ref());
    let bob_payload = payload_for(&bob_keypair, crypto.as_ref());

    let (mut alice_stream, mut bob_stream) = UnixStream::pair().unwrap();
    let alice_crypto = crypto.clone();
    let alice_payload_for_alice = alice_payload.clone();
    let bob_payload_for_alice = bob_payload.clone();
    let alice_thread = thread::spawn(move || {
        perform(
            &mut alice_stream,
            alice_crypto.as_ref(),
            &alice_payload_for_alice,
            &bob_payload_for_alice,
            &alice_keypair,
            KeyAgreementRole::Alice,
        )
    });

    let bob_master = perform(
        &mut bob_stream,
        crypto.as_ref(),
        &bob_payload,
        &alice_payload,
        &bob_keypair,
        KeyAgreementRole::Bob,
    )
    .unwrap();
    let alice_master = alice_thread.join().unwrap().unwrap();
    assert_eq!(alice_master.as_bytes(), bob_master.as_bytes());
    assert_ne!(alice_master.as_bytes(), &[0u8; 32]);
}

#[test]
fn bqp_rejects_a_commitment_mismatch() {
    let crypto = crypto();
    let alice_keypair = AgreementKeyPair::generate().unwrap();
    let bob_keypair = AgreementKeyPair::generate().unwrap();
    let alice_payload = payload_for(&alice_keypair, crypto.as_ref());
    let wrong_bob_payload = Payload::new([0xFF; COMMIT_LENGTH], Vec::new()).unwrap();

    let (mut alice_stream, mut bob_stream) = UnixStream::pair().unwrap();
    let alice_crypto = crypto.clone();
    let alice_payload_for_alice = alice_payload.clone();
    let wrong_bob_payload_for_alice = wrong_bob_payload.clone();
    let alice_thread = thread::spawn(move || {
        perform(
            &mut alice_stream,
            alice_crypto.as_ref(),
            &alice_payload_for_alice,
            &wrong_bob_payload_for_alice,
            &alice_keypair,
            KeyAgreementRole::Alice,
        )
    });

    let bob_result = perform(
        &mut bob_stream,
        crypto.as_ref(),
        &wrong_bob_payload,
        &alice_payload,
        &bob_keypair,
        KeyAgreementRole::Bob,
    );
    let alice_result = alice_thread.join().unwrap();
    assert!(matches!(
        alice_result,
        Err(KeyAgreementError::InvalidCommitment)
    ));
    assert!(bob_result.is_err());
}
