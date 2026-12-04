use std::net::{Shutdown, TcpListener};
use std::sync::{Arc, Barrier};
use std::thread;

use bramble_api::keyagreement::{KeyAgreementCrypto, KeyAgreementRole, Payload};
use bramble_core::crypto::DefaultCrypto;
use bramble_core::DefaultKeyAgreementCrypto;
use bramble_crypto::AgreementKeyPair;
use briar_api::BriarClient;
use briar_core::InMemoryBriar;
use briar_core::LanHandshakeParams;

fn payload_for(keypair: &AgreementKeyPair, crypto: &dyn KeyAgreementCrypto) -> Payload {
    let commitment = crypto.derive_key_commitment(keypair.public_key()).unwrap();
    Payload::new(commitment, Vec::new()).unwrap()
}

#[test]
fn tcp_handshake_and_sync_between_two_clients() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let crypto: Arc<dyn KeyAgreementCrypto> =
        Arc::new(DefaultKeyAgreementCrypto::new(Arc::new(DefaultCrypto)));

    let alice = Arc::new(InMemoryBriar::new("alice").unwrap());
    let bob = Arc::new(InMemoryBriar::new("bob").unwrap());
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_handshake = alice.handshake_public_key();
    let bob_handshake = bob.handshake_public_key();

    let alice_bqp = AgreementKeyPair::generate().unwrap();
    let bob_bqp = AgreementKeyPair::generate().unwrap();
    let alice_payload = payload_for(&alice_bqp, crypto.as_ref());
    let bob_payload = payload_for(&bob_bqp, crypto.as_ref());
    let bob_payload_for_alice = bob_payload.clone();
    let alice_payload_for_bob = alice_payload.clone();
    let barrier = Arc::new(Barrier::new(2));

    let alice_handle = {
        let barrier = Arc::clone(&barrier);
        let alice = Arc::clone(&alice);
        thread::spawn(move || {
            let stream = std::net::TcpStream::connect(address).unwrap();
            let contact = alice
                .complete_lan_handshake(
                    stream.try_clone().unwrap(),
                    &LanHandshakeParams {
                        bqp_keypair: &alice_bqp,
                        our_bqp_payload: &alice_payload,
                        their_bqp_payload: &bob_payload_for_alice,
                        role: KeyAgreementRole::Alice,
                        their_static_public_key: &bob_handshake,
                    },
                )
                .unwrap();
            barrier.wait();
            alice.send_message(contact.id, "over tcp").unwrap();
            drop(stream);
            let mut sync = std::net::TcpStream::connect(address).unwrap();
            alice.write_sync_stream(contact.id, &mut sync).unwrap();
            sync.shutdown(Shutdown::Write).unwrap();
            contact
        })
    };

    let (bob_stream, _) = listener.accept().unwrap();
    let bob_contact = bob
        .complete_lan_handshake(
            bob_stream.try_clone().unwrap(),
            &LanHandshakeParams {
                bqp_keypair: &bob_bqp,
                our_bqp_payload: &bob_payload,
                their_bqp_payload: &alice_payload_for_bob,
                role: KeyAgreementRole::Bob,
                their_static_public_key: &alice_handshake,
            },
        )
        .unwrap();
    barrier.wait();
    let alice_contact = alice_handle.join().unwrap();
    assert_eq!(alice_contact.author, bob.identity().unwrap().author);
    assert_eq!(bob_contact.author, alice.identity().unwrap().author);

    // Alice writes the sync stream on the same connection after the handshake;
    // Bob reads it after accepting a fresh connection.
    let (mut sync_stream, _) = listener.accept().unwrap();
    let imported = bob.read_sync_stream(&mut sync_stream).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].text, "over tcp");
}
