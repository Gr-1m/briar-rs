use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{AuthorId, BriarClient, BriarError, MAX_PRIVATE_GROUP_POST_TEXT_LENGTH};
use briar_core::InMemoryBriar;

#[test]
fn private_group_members_and_posts_round_trip() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let alice_id = *alice.identity().unwrap().author.id();
    let bob_id = AuthorId::from_bytes([0x22; 32]);
    let group = alice.create_private_group("Core", &[bob_id]).unwrap();
    assert_eq!(group.creator.id(), &alice_id);
    let mut expected_members = vec![alice_id, bob_id];
    expected_members.sort();
    assert_eq!(group.members, expected_members);
    assert_eq!(alice.private_groups().unwrap(), vec![group.clone()]);
    assert_eq!(alice.private_group(group.id).unwrap(), group);
    assert!(alice.capabilities().private_groups);

    let carol_id = AuthorId::from_bytes([0x33; 32]);
    let updated = alice.add_private_group_member(group.id, carol_id).unwrap();
    assert!(updated.members.contains(&carol_id));
    let updated = alice.remove_private_group_member(group.id, bob_id).unwrap();
    assert!(!updated.members.contains(&bob_id));
    assert!(matches!(
        alice.remove_private_group_member(group.id, alice_id),
        Err(BriarError::InvalidArgument(_))
    ));

    let first = alice
        .send_private_group_message(group.id, "hello group", None)
        .unwrap();
    let reply = alice
        .send_private_group_message(group.id, "reply", Some(first.id))
        .unwrap();
    assert_eq!(reply.parent, Some(first.id));
    assert_eq!(
        alice.private_group_messages(group.id).unwrap(),
        vec![first, reply]
    );
    alice.remove_private_group(group.id).unwrap();
    assert!(alice.private_groups().unwrap().is_empty());
}

#[test]
fn private_group_validation() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    assert!(matches!(
        alice.create_private_group("", &[]),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.create_private_group(&"g".repeat(101), &[]),
        Err(BriarError::InvalidArgument(_))
    ));
    let group = alice.create_private_group("valid", &[]).unwrap();
    assert!(matches!(
        alice.send_private_group_message(
            group.id,
            &"x".repeat(MAX_PRIVATE_GROUP_POST_TEXT_LENGTH + 1),
            None
        ),
        Err(BriarError::InvalidArgument(_))
    ));
    let missing = bramble_sync::GroupId::from_bytes([0x44; 32]);
    assert!(matches!(
        alice.private_group(missing),
        Err(BriarError::NotFound)
    ));
    assert!(matches!(
        alice.send_private_group_message(
            group.id,
            "x",
            Some(bramble_sync::MessageId::from_bytes([0x45; 32]))
        ),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn private_groups_survive_encrypted_reopen_and_reverify_signatures() {
    let path = std::env::temp_dir().join(format!(
        "briar-group-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let group = alice.create_private_group("persisted", &[]).unwrap();
    let post = alice
        .send_private_group_message(group.id, "persisted post", None)
        .unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.private_groups().unwrap(), vec![group.clone()]);
    assert_eq!(
        reopened.private_group_messages(group.id).unwrap(),
        vec![post]
    );
    std::fs::remove_file(path).unwrap();
}
