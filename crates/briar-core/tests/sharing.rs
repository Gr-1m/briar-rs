use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, BriarError, ShareTarget};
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
fn share_targets_with_contacts() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, false).unwrap();
    let blog = alice.blogs().unwrap().remove(0);
    let forum = alice.create_forum("Share Forum").unwrap();
    let group = alice.create_private_group("Share Group", &[]).unwrap();
    assert!(alice.capabilities().sharing);

    for target in [
        ShareTarget::Blog(blog.id),
        ShareTarget::Forum(forum.id),
        ShareTarget::PrivateGroup(group.id),
    ] {
        let share = alice.share_with_contact(contact.id, target).unwrap();
        assert_eq!(share.contact_id, contact.id);
        assert_eq!(share.target, target);
    }
    assert_eq!(alice.shares().unwrap().len(), 3);
    assert_eq!(alice.shares_for_contact(contact.id).unwrap().len(), 3);
    assert!(matches!(
        alice.share_with_contact(contact.id, ShareTarget::Blog(blog.id)),
        Err(BriarError::Conflict(_))
    ));

    alice
        .remove_share(contact.id, ShareTarget::Blog(blog.id))
        .unwrap();
    assert_eq!(alice.shares().unwrap().len(), 2);
    assert!(matches!(
        alice.remove_share(contact.id, ShareTarget::Blog(blog.id)),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn sharing_validates_contact_and_target() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, false).unwrap();
    let blog = alice.blogs().unwrap().remove(0);
    let missing_group = bramble_sync::GroupId::from_bytes([0x42; 32]);
    assert!(matches!(
        alice.share_with_contact(contact.id, ShareTarget::Blog(missing_group)),
        Err(BriarError::NotFound)
    ));
    assert!(matches!(
        alice.share_with_contact(briar_api::ContactId::new(99), ShareTarget::Blog(blog.id)),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn shares_survive_encrypted_reopen() {
    let path = std::env::temp_dir().join(format!(
        "briar-share-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, false).unwrap();
    let forum = alice.create_forum("Persisted Share").unwrap();
    let share = alice
        .share_with_contact(contact.id, ShareTarget::Forum(forum.id))
        .unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.shares().unwrap(), vec![share]);
    std::fs::remove_file(path).unwrap();
}
