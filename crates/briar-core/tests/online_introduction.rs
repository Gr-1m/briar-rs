use std::io::Cursor;
use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, IntroductionStatus};
use briar_core::InMemoryBriar;

fn sync(from: &InMemoryBriar, to: &InMemoryBriar, contact_id: briar_api::ContactId) {
    let mut stream = Vec::new();
    from.write_sync_stream(contact_id, &mut stream).unwrap();
    to.read_sync_stream(Cursor::new(stream)).unwrap();
}

#[test]
fn three_party_introduction_authenticates_and_adds_contacts() {
    let alice = InMemoryBriar::new("alice").unwrap();
    let bob_path = std::env::temp_dir().join(format!(
        "briar-intro-bob-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bob = InMemoryBriar::open(&bob_path, "bob", "password").unwrap();
    let carol = InMemoryBriar::new("carol").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    carol.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let carol_author = carol.identity().unwrap().author;
    let alice_bob = alice.add_contact(bob_author.clone(), None, true).unwrap();
    let alice_carol = alice.add_contact(carol_author.clone(), None, true).unwrap();
    let bob_alice = bob.add_contact(alice_author.clone(), None, true).unwrap();
    let carol_alice = carol.add_contact(alice_author.clone(), None, true).unwrap();

    let introduction = alice
        .create_introduction(*bob_author.id(), *carol_author.id(), "meet")
        .unwrap();
    assert_eq!(introduction.status, IntroductionStatus::Pending);

    sync(&alice, &bob, alice_bob.id);
    sync(&alice, &carol, alice_carol.id);
    let bob_intro = bob.introductions().unwrap().remove(0);
    let carol_intro = carol.introductions().unwrap().remove(0);
    assert_eq!(bob_intro.status, IntroductionStatus::Pending);
    assert_eq!(carol_intro.status, IntroductionStatus::Pending);
    assert_eq!(bob_intro.second, *carol_author.id());
    assert_eq!(carol_intro.second, *bob_author.id());

    drop(bob);
    let bob = InMemoryBriar::open(&bob_path, "bob", "password").unwrap();
    bob.start().unwrap();
    let bob_intro = bob.introductions().unwrap().remove(0);
    assert_eq!(bob_intro.status, IntroductionStatus::Pending);

    bob.respond_to_introduction(bob_intro.id, true).unwrap();
    carol.respond_to_introduction(carol_intro.id, true).unwrap();

    let mut accepted = false;
    for _ in 0..20 {
        sync(&bob, &alice, bob_alice.id);
        sync(&carol, &alice, carol_alice.id);
        sync(&alice, &bob, alice_bob.id);
        sync(&alice, &carol, alice_carol.id);
        let bob_done = bob
            .introductions()
            .unwrap()
            .iter()
            .any(|intro| intro.status == IntroductionStatus::Accepted);
        let carol_done = carol
            .introductions()
            .unwrap()
            .iter()
            .any(|intro| intro.status == IntroductionStatus::Accepted);
        if bob_done && carol_done {
            accepted = true;
            break;
        }
    }
    assert!(accepted, "introduction sessions did not activate");
    assert!(bob
        .contacts()
        .unwrap()
        .iter()
        .any(|contact| contact.author.id() == carol_author.id()));
    assert!(carol
        .contacts()
        .unwrap()
        .iter()
        .any(|contact| contact.author.id() == bob_author.id()));
    std::fs::remove_file(bob_path).unwrap();
}
