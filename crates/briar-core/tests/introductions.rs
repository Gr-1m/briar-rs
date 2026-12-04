use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, BriarError, IntroductionStatus};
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
fn introductions_create_answer_and_remove() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let carol = remote_author(&alice, "carol");
    let bob_contact = alice.add_contact(bob.clone(), None, false).unwrap();
    let carol_contact = alice.add_contact(carol.clone(), None, false).unwrap();
    assert!(alice.capabilities().introductions);

    let introduction = alice
        .create_introduction(*bob.id(), *carol.id(), "meet each other")
        .unwrap();
    assert_eq!(introduction.first, *bob.id());
    assert_eq!(introduction.second, *carol.id());
    assert_eq!(introduction.status, IntroductionStatus::Pending);
    assert_eq!(alice.introductions().unwrap(), vec![introduction.clone()]);
    assert_eq!(alice.introduction(introduction.id).unwrap(), introduction);

    let accepted = alice
        .respond_to_introduction(introduction.id, true)
        .unwrap();
    assert_eq!(accepted.status, IntroductionStatus::Accepted);
    assert!(matches!(
        alice.respond_to_introduction(introduction.id, false),
        Err(BriarError::Conflict(_))
    ));
    alice.remove_introduction(introduction.id).unwrap();
    assert!(alice.introductions().unwrap().is_empty());
    let _ = (bob_contact, carol_contact);
}

#[test]
fn introduction_validation() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let bob_contact = alice.add_contact(bob.clone(), None, false).unwrap();
    assert!(matches!(
        alice.create_introduction(*bob.id(), *bob.id(), "self"),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.create_introduction(
            *bob.id(),
            briar_api::AuthorId::from_bytes([9; 32]),
            "missing"
        ),
        Err(BriarError::NotFound)
    ));
    let introduction =
        alice.create_introduction(*bob.id(), *alice.identity().unwrap().author.id(), "local");
    assert!(matches!(introduction, Err(BriarError::NotFound)));
    let _ = bob_contact;
}

#[test]
fn introductions_survive_encrypted_reopen() {
    let path = std::env::temp_dir().join(format!(
        "briar-intro-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let carol = remote_author(&alice, "carol");
    alice.add_contact(bob.clone(), None, false).unwrap();
    alice.add_contact(carol.clone(), None, false).unwrap();
    let introduction = alice
        .create_introduction(*bob.id(), *carol.id(), "persisted intro")
        .unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(
        reopened.introductions().unwrap(),
        vec![introduction.clone()]
    );
    let next = reopened
        .respond_to_introduction(introduction.id, false)
        .unwrap();
    assert_eq!(next.status, IntroductionStatus::Declined);
    std::fs::remove_file(path).unwrap();
}
