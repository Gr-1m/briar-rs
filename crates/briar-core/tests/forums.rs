use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, BriarError, MAX_FORUM_POST_TEXT_LENGTH};
use briar_core::InMemoryBriar;

#[test]
fn local_forum_posts_and_threads_round_trip() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let forum = alice.create_forum("Rust").unwrap();
    assert_eq!(forum.name, "Rust");
    assert_eq!(forum.salt.len(), 32);
    assert_eq!(alice.forums().unwrap(), vec![forum.clone()]);
    assert_eq!(alice.forum(forum.id).unwrap(), forum);
    assert!(alice.capabilities().forums);

    let first = alice.create_forum_post(forum.id, "root", None).unwrap();
    assert_eq!(first.forum_id, forum.id);
    assert_eq!(first.text, "root");
    assert!(first.parent.is_none());
    assert!(first.local);
    assert!(first.read);
    let reply = alice
        .create_forum_post(forum.id, "reply", Some(first.id))
        .unwrap();
    assert_eq!(reply.parent, Some(first.id));
    assert_eq!(
        alice.forum_posts(forum.id).unwrap(),
        vec![first.clone(), reply.clone()]
    );

    alice
        .mark_forum_post_read(forum.id, first.id, false)
        .unwrap();
    assert!(!alice.forum_posts(forum.id).unwrap()[0].read);
    alice.remove_forum(forum.id).unwrap();
    assert!(alice.forums().unwrap().is_empty());
    assert!(matches!(alice.forum(forum.id), Err(BriarError::NotFound)));
}

#[test]
fn forum_validation_and_unknown_ids() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    assert!(matches!(
        alice.create_forum(""),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.create_forum(&"n".repeat(101)),
        Err(BriarError::InvalidArgument(_))
    ));
    let forum = alice.create_forum("valid").unwrap();
    assert!(matches!(
        alice.create_forum_post(forum.id, &"x".repeat(MAX_FORUM_POST_TEXT_LENGTH + 1), None),
        Err(BriarError::InvalidArgument(_))
    ));
    let missing = bramble_sync::GroupId::from_bytes([0x42; 32]);
    assert!(matches!(alice.forum(missing), Err(BriarError::NotFound)));
    assert!(matches!(
        alice.create_forum_post(missing, "x", None),
        Err(BriarError::NotFound)
    ));
    let missing_parent = bramble_sync::MessageId::from_bytes([0x43; 32]);
    assert!(matches!(
        alice.create_forum_post(forum.id, "x", Some(missing_parent)),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn forums_survive_encrypted_reopen_and_reverify_signatures() {
    let path = std::env::temp_dir().join(format!(
        "briar-forum-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let forum = alice.create_forum("persisted forum").unwrap();
    let post = alice
        .create_forum_post(forum.id, "persisted post", None)
        .unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.forums().unwrap(), vec![forum.clone()]);
    assert_eq!(reopened.forum_posts(forum.id).unwrap(), vec![post]);
    std::fs::remove_file(path).unwrap();
}
