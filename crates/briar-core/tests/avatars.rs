use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, BriarError, MAX_AVATAR_SIZE};
use briar_core::InMemoryBriar;

#[test]
fn local_avatar_set_get_and_delete() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let author_id = *alice.identity().unwrap().author.id();
    assert!(alice.avatar(author_id).unwrap().is_none());
    assert!(alice.capabilities().avatars);

    let avatar = alice.set_avatar("image/png", b"PNG").unwrap();
    assert_eq!(avatar.author_id, author_id);
    assert_eq!(avatar.content_type, "image/png");
    assert_eq!(avatar.data, b"PNG");
    assert_eq!(alice.avatar(author_id).unwrap(), Some(avatar.clone()));

    alice.delete_avatar().unwrap();
    assert!(alice.avatar(author_id).unwrap().is_none());
}

#[test]
fn avatar_validation() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    assert!(matches!(
        alice.set_avatar("", b"x"),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.set_avatar("image/png", &[]),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.set_avatar("image/png", &vec![0u8; MAX_AVATAR_SIZE + 1]),
        Err(BriarError::InvalidArgument(_))
    ));
}

#[test]
fn avatar_survives_encrypted_reopen() {
    let path = std::env::temp_dir().join(format!(
        "briar-avatar-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let avatar = alice.set_avatar("image/jpeg", b"JPEG").unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.avatar(avatar.author_id).unwrap(), Some(avatar));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn avatar_updates_sync_over_contact_stream_and_persist() {
    let alice = InMemoryBriar::new("alice").unwrap();
    let path = std::env::temp_dir().join(format!(
        "briar-avatar-sync-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let bob = InMemoryBriar::open(&path, "bob", "password").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author, None, true).unwrap();
    bob.add_contact(alice_author.clone(), None, true).unwrap();

    let avatar = alice.set_avatar("image/png", b"PNG").unwrap();
    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    bob.read_sync_stream(std::io::Cursor::new(stream)).unwrap();
    assert_eq!(
        bob.avatar(*alice_author.id()).unwrap(),
        Some(avatar.clone())
    );

    let updated = alice.set_avatar("image/jpeg", b"JPEG").unwrap();
    assert!(updated.version > avatar.version);
    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    bob.read_sync_stream(std::io::Cursor::new(stream)).unwrap();
    assert_eq!(
        bob.avatar(*alice_author.id()).unwrap(),
        Some(updated.clone())
    );
    drop(bob);

    let reopened = InMemoryBriar::open(&path, "bob", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.avatar(*alice_author.id()).unwrap(), Some(updated));
    std::fs::remove_file(path).unwrap();
}
