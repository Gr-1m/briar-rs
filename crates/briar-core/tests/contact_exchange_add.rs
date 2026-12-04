use briar_api::BriarClient;
use briar_core::InMemoryBriar;

fn remote_author(client: &InMemoryBriar, name: &str) -> briar_api::Author {
    let keypair = client.core().crypto().generate_signature_keypair().unwrap();
    client
        .core()
        .authors()
        .create_author(name, *keypair.public_key())
        .unwrap()
}

#[test]
fn contact_exchange_timestamp_is_used_when_adding_contact() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice
        .add_contact_from_exchange(bob.clone(), 123, Some("B".into()), true)
        .unwrap();
    assert_eq!(contact.author, bob);
    assert_eq!(contact.added_at, 123);
    assert!(contact.verified);
    assert_eq!(alice.contacts().unwrap(), vec![contact.clone()]);
    assert_eq!(alice.contact(contact.id).unwrap(), contact);
}
