use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Barrier};
use std::thread;

use bramble_api::keyagreement::{KeyAgreementCrypto, KeyAgreementRole, Payload};
use bramble_core::crypto::DefaultCrypto;
use bramble_core::DefaultKeyAgreementCrypto;
use bramble_crypto::AgreementKeyPair;
use bramble_tor::Socks5Config;
use briar_api::BriarClient;
use briar_core::{InMemoryBriar, LanHandshakeParams};

fn payload_for(keypair: &AgreementKeyPair, crypto: &dyn KeyAgreementCrypto) -> Payload {
    let commitment = crypto.derive_key_commitment(keypair.public_key()).unwrap();
    Payload::new(commitment, Vec::new()).unwrap()
}

fn fake_socks_proxy(upstream: std::net::SocketAddr) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        client.write_all(&[0x05, 0x00]).unwrap();
        let mut header = [0u8; 5];
        client.read_exact(&mut header).unwrap();
        assert_eq!(&header[..4], &[0x05, 0x01, 0x00, 0x03]);
        let mut host = vec![0u8; usize::from(header[4])];
        client.read_exact(&mut host).unwrap();
        let mut port = [0u8; 2];
        client.read_exact(&mut port).unwrap();
        assert_eq!(host, b"example.onion");
        assert_eq!(u16::from_be_bytes(port), 80);
        let server = TcpStream::connect(upstream).unwrap();
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .unwrap();
        let mut client_read = client.try_clone().unwrap();
        let mut server_write = server.try_clone().unwrap();
        let a_to_b = thread::spawn(move || {
            let _ = std::io::copy(&mut client_read, &mut server_write);
            let _ = server_write.shutdown(Shutdown::Write);
        });
        let mut server_read = server.try_clone().unwrap();
        let mut client_write = client.try_clone().unwrap();
        let b_to_a = thread::spawn(move || {
            let _ = std::io::copy(&mut server_read, &mut client_write);
            let _ = client_write.shutdown(Shutdown::Write);
        });
        let _ = a_to_b.join();
        let _ = b_to_a.join();
    });
    address
}

#[test]
fn tor_socks_handshake_exchanges_contacts() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = fake_socks_proxy(address);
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
    let bob_for_thread = Arc::clone(&bob);
    let bob_barrier = Arc::clone(&barrier);
    let bob_thread = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let contact = bob_for_thread
            .complete_lan_handshake(
                stream.try_clone().unwrap(),
                &LanHandshakeParams {
                    bqp_keypair: &bob_bqp,
                    our_bqp_payload: &bob_payload,
                    their_bqp_payload: &alice_payload_for_bob,
                    role: KeyAgreementRole::Bob,
                    their_static_public_key: &alice_handshake,
                },
            )
            .unwrap();
        bob_barrier.wait();
        drop(stream);
        contact
    });

    let alice_result = alice.complete_tor_handshake(
        "example.onion",
        80,
        &Socks5Config::new(proxy),
        &LanHandshakeParams {
            bqp_keypair: &alice_bqp,
            our_bqp_payload: &alice_payload,
            their_bqp_payload: &bob_payload_for_alice,
            role: KeyAgreementRole::Alice,
            their_static_public_key: &bob_handshake,
        },
    );
    barrier.wait();
    let alice_contact = alice_result.unwrap();
    let bob_contact = bob_thread.join().unwrap();
    assert_eq!(alice_contact.author, bob.identity().unwrap().author);
    assert_eq!(bob_contact.author, alice.identity().unwrap().author);
}
