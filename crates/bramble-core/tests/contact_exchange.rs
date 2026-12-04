use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use bramble_api::identity::AuthorFactory;
use bramble_core::contact_exchange::{exchange_contact_info, ContactExchangeContext};
use bramble_core::crypto::DefaultCrypto;
use bramble_core::identity::DefaultAuthorFactory;
use bramble_crypto::{SecretKey, SignatureKeyPair};

#[test]
fn contact_exchange_authenticates_both_authors() {
    let crypto = Arc::new(DefaultCrypto);
    let authors = Arc::new(DefaultAuthorFactory);
    let alice_keys = SignatureKeyPair::generate().unwrap();
    let bob_keys = SignatureKeyPair::generate().unwrap();
    let alice = authors
        .create_author("alice", *alice_keys.public_key())
        .unwrap();
    let bob = authors
        .create_author("bob", *bob_keys.public_key())
        .unwrap();
    let master_key = SecretKey::new([0x5A; 32]);
    let alice_master_key = SecretKey::new([0x5A; 32]);

    let (mut alice_stream, mut bob_stream) = UnixStream::pair().unwrap();
    let alice_reader = alice_stream.try_clone().unwrap();
    let bob_reader = bob_stream.try_clone().unwrap();
    let alice_author = alice.clone();
    let alice_crypto = Arc::clone(&crypto);
    let alice_authors = Arc::clone(&authors);
    let alice_thread = thread::spawn(move || {
        exchange_contact_info(
            alice_reader,
            &mut alice_stream,
            &ContactExchangeContext {
                crypto: alice_crypto.as_ref(),
                authors: alice_authors.as_ref(),
                master_key: &alice_master_key,
                alice: true,
                local_author: &alice_author,
                local_keypair: &alice_keys,
                timestamp: 100,
            },
        )
    });
    let bob_peer = exchange_contact_info(
        bob_reader,
        &mut bob_stream,
        &ContactExchangeContext {
            crypto: crypto.as_ref(),
            authors: authors.as_ref(),
            master_key: &master_key,
            alice: false,
            local_author: &bob,
            local_keypair: &bob_keys,
            timestamp: 200,
        },
    )
    .unwrap();
    let alice_peer = alice_thread.join().unwrap().unwrap();

    assert_eq!(alice_peer.author, bob);
    assert_eq!(alice_peer.timestamp, 200);
    assert!(alice_peer.transport_properties.is_empty());
    assert_eq!(bob_peer.author, alice);
    assert_eq!(bob_peer.timestamp, 100);
    assert!(bob_peer.transport_properties.is_empty());
}
