use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use bramble_api::keyagreement::{
    perform as perform_bqp, KeyAgreementCrypto, KeyAgreementRole, Payload,
};
use bramble_core::contact::{
    derive_contact_transport_keys, perform_bhp, BhpError, BhpResult, ContactTransportKeys,
};
use bramble_core::crypto::DefaultCrypto;
use bramble_core::keyagreement::DefaultKeyAgreementCrypto;
use bramble_crypto::{AgreementKeyPair, AgreementPublicKey, SecretKey};
use bramble_transport::keys::{is_alice, TransportId};

fn crypto() -> Arc<dyn KeyAgreementCrypto> {
    Arc::new(DefaultKeyAgreementCrypto::new(Arc::new(DefaultCrypto)))
}

fn payload_for(keypair: &AgreementKeyPair, crypto: &dyn KeyAgreementCrypto) -> Payload {
    let commitment = crypto.derive_key_commitment(keypair.public_key()).unwrap();
    Payload::new(commitment, Vec::new()).unwrap()
}

struct HandshakeOutput {
    bqp_master: SecretKey,
    bhp: BhpResult,
    transport: ContactTransportKeys,
}

#[allow(clippy::too_many_arguments)]
fn run_party(
    stream: &mut UnixStream,
    crypto: &dyn KeyAgreementCrypto,
    our_bqp_payload: &Payload,
    their_bqp_payload: &Payload,
    our_bqp_keypair: &AgreementKeyPair,
    bqp_role: KeyAgreementRole,
    our_static: &AgreementKeyPair,
    their_static_public: &AgreementPublicKey,
) -> Result<HandshakeOutput, BhpError> {
    let bqp_master = perform_bqp(
        stream,
        crypto,
        our_bqp_payload,
        their_bqp_payload,
        our_bqp_keypair,
        bqp_role,
    )
    .expect("BQP should succeed");
    let bhp = perform_bhp(stream, our_static, their_static_public)?;
    let transport = derive_contact_transport_keys(
        their_static_public,
        our_static,
        &TransportId::new("lan").unwrap(),
        1,
        true,
    )
    .unwrap();
    Ok(HandshakeOutput {
        bqp_master,
        bhp,
        transport,
    })
}

fn keypair_for_role(target_alice: bool, against: &AgreementKeyPair) -> AgreementKeyPair {
    loop {
        let keypair = AgreementKeyPair::generate().unwrap();
        if is_alice(keypair.public_key(), against) == target_alice {
            return keypair;
        }
    }
}

#[test]
fn bqp_and_bhp_connect_and_derive_matching_transport_keys() {
    let crypto = crypto();
    let alice_bqp = AgreementKeyPair::generate().unwrap();
    let bob_bqp = AgreementKeyPair::generate().unwrap();
    let alice_bqp_payload = payload_for(&alice_bqp, crypto.as_ref());
    let bob_bqp_payload = payload_for(&bob_bqp, crypto.as_ref());
    let alice_static = AgreementKeyPair::generate().unwrap();
    let bob_static = AgreementKeyPair::generate().unwrap();
    let alice_static_public = *alice_static.public_key();
    let bob_static_public = *bob_static.public_key();

    let (mut alice_stream, mut bob_stream) = UnixStream::pair().unwrap();
    let alice_crypto = crypto.clone();
    let alice_bqp_payload_thread = alice_bqp_payload.clone();
    let bob_bqp_payload_thread = bob_bqp_payload.clone();
    let alice_thread = thread::spawn(move || {
        run_party(
            &mut alice_stream,
            alice_crypto.as_ref(),
            &alice_bqp_payload_thread,
            &bob_bqp_payload_thread,
            &alice_bqp,
            KeyAgreementRole::Alice,
            &alice_static,
            &bob_static_public,
        )
    });

    let bob_output = run_party(
        &mut bob_stream,
        crypto.as_ref(),
        &bob_bqp_payload,
        &alice_bqp_payload,
        &bob_bqp,
        KeyAgreementRole::Bob,
        &bob_static,
        &alice_static_public,
    )
    .unwrap();
    let alice_output = alice_thread.join().unwrap().unwrap();

    assert_eq!(
        alice_output.bqp_master.as_bytes(),
        bob_output.bqp_master.as_bytes()
    );
    assert_eq!(
        alice_output.bhp.master_key.as_bytes(),
        bob_output.bhp.master_key.as_bytes()
    );
    assert_ne!(alice_output.bhp.alice, bob_output.bhp.alice);
    assert_eq!(
        alice_output.transport.static_master_key.as_bytes(),
        bob_output.transport.static_master_key.as_bytes()
    );
    assert_eq!(
        alice_output.transport.handshake_root_key.as_bytes(),
        bob_output.transport.handshake_root_key.as_bytes()
    );

    let alice_keys = &alice_output.transport.transport_keys;
    let bob_keys = &bob_output.transport.transport_keys;
    assert!(alice_keys.is_handshake_mode());
    assert!(bob_keys.is_handshake_mode());
    assert_eq!(
        alice_keys.current_outgoing_keys().tag_key(),
        bob_keys.current_incoming_keys().tag_key()
    );
    assert_eq!(
        alice_keys.current_outgoing_keys().header_key(),
        bob_keys.current_incoming_keys().header_key()
    );
    assert_eq!(
        bob_keys.current_outgoing_keys().tag_key(),
        alice_keys.current_incoming_keys().tag_key()
    );
    assert_eq!(
        bob_keys.current_outgoing_keys().header_key(),
        alice_keys.current_incoming_keys().header_key()
    );
}

#[test]
fn bhp_rejects_a_peer_with_the_wrong_static_key() {
    let crypto = crypto();
    let alice_bqp = AgreementKeyPair::generate().unwrap();
    let bob_bqp = AgreementKeyPair::generate().unwrap();
    let alice_bqp_payload = payload_for(&alice_bqp, crypto.as_ref());
    let bob_bqp_payload = payload_for(&bob_bqp, crypto.as_ref());
    let alice_static = AgreementKeyPair::generate().unwrap();
    let bob_static = AgreementKeyPair::generate().unwrap();
    // BHP roles are determined by the remote static key ordering. Choose
    // wrong remote keys that preserve the complementary roles, otherwise
    // both peers could try to speak first and deadlock before the proof
    // check can fail.
    let alice_role = is_alice(bob_static.public_key(), &alice_static);
    let bob_role = is_alice(alice_static.public_key(), &bob_static);
    assert_ne!(alice_role, bob_role);
    let wrong_alice_remote = keypair_for_role(alice_role, &alice_static);
    let wrong_bob_remote = keypair_for_role(bob_role, &bob_static);
    let wrong_alice_public = *wrong_alice_remote.public_key();
    let wrong_bob_public = *wrong_bob_remote.public_key();

    let (mut alice_stream, mut bob_stream) = UnixStream::pair().unwrap();
    let alice_crypto = crypto.clone();
    let alice_bqp_payload_thread = alice_bqp_payload.clone();
    let bob_bqp_payload_thread = bob_bqp_payload.clone();
    let alice_thread = thread::spawn(move || {
        perform_bqp(
            &mut alice_stream,
            alice_crypto.as_ref(),
            &alice_bqp_payload_thread,
            &bob_bqp_payload_thread,
            &alice_bqp,
            KeyAgreementRole::Alice,
        )
        .expect("BQP should succeed");
        perform_bhp(&mut alice_stream, &alice_static, &wrong_alice_public)
    });

    perform_bqp(
        &mut bob_stream,
        crypto.as_ref(),
        &bob_bqp_payload,
        &alice_bqp_payload,
        &bob_bqp,
        KeyAgreementRole::Bob,
    )
    .expect("BQP should succeed");
    let bob_result = perform_bhp(&mut bob_stream, &bob_static, &wrong_bob_public);
    let alice_result = alice_thread.join().unwrap();

    assert!(matches!(alice_result, Err(BhpError::InvalidProof)));
    assert!(matches!(bob_result, Err(BhpError::InvalidProof)));
}
