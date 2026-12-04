use briar_api::{BriarClient, ShareTarget, SharingInvitationStatus};
use briar_core::InMemoryBriar;

#[test]
fn sharing_invite_is_delivered_and_accepted() {
    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author.clone(), None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author.clone(), None, true).unwrap();
    let forum = alice.create_forum("shared forum").unwrap();

    let share = alice
        .share_with_contact(alice_contact.id, ShareTarget::Forum(forum.id))
        .unwrap();
    assert_eq!(share.target, ShareTarget::Forum(forum.id));

    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    assert!(bob
        .read_sync_stream(std::io::Cursor::new(stream))
        .unwrap()
        .is_empty());

    let invitations = bob.sharing_invitations().unwrap();
    assert_eq!(invitations.len(), 1);
    let invitation = &invitations[0];
    assert_eq!(invitation.contact_id, bob_contact.id);
    assert_eq!(invitation.descriptor.target, ShareTarget::Forum(forum.id));
    assert_eq!(invitation.descriptor.name, "shared forum");
    assert_eq!(invitation.status, SharingInvitationStatus::Pending);
    assert_eq!(invitation.inviter, *alice_author.id());
    assert_eq!(bob.forum(forum.id).unwrap_err().to_string(), "not found");

    let accepted = bob
        .respond_to_sharing_invitation(invitation.id, true)
        .unwrap();
    assert_eq!(accepted.status, SharingInvitationStatus::Accepted);
    assert_eq!(bob.forum(forum.id).unwrap().name, "shared forum");
    assert_eq!(bob.forum_posts(forum.id).unwrap(), Vec::new());
    assert_eq!(bob.shares_for_contact(bob_contact.id).unwrap().len(), 1);

    let post = alice
        .create_forum_post(forum.id, "distributed post", None)
        .unwrap();
    let mut group_stream = Vec::new();
    alice
        .write_group_sync_stream(forum.id, &mut group_stream)
        .unwrap();
    assert_eq!(
        bob.read_group_sync_stream(std::io::Cursor::new(group_stream))
            .unwrap(),
        1
    );
    let posts = bob.forum_posts(forum.id).unwrap();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].id, post.id);
    assert_eq!(posts[0].text, "distributed post");
    assert!(!posts[0].local);
}

#[test]
fn sharing_invitations_survive_encrypted_reopen() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let path = std::env::temp_dir().join(format!(
        "briar-sharing-invite-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::open(&path, "bob", "password").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let bob_author = bob.identity().unwrap().author;
    let alice_author = alice.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author, None, true).unwrap();
    bob.add_contact(alice_author, None, true).unwrap();
    let blog = alice.blogs().unwrap().remove(0);
    alice
        .share_with_contact(alice_contact.id, ShareTarget::Blog(blog.id))
        .unwrap();
    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    bob.read_sync_stream(std::io::Cursor::new(stream)).unwrap();
    let invitation = bob.sharing_invitations().unwrap().remove(0);
    drop(bob);

    let reopened = InMemoryBriar::open(&path, "bob", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.sharing_invitations().unwrap(), vec![invitation]);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn blog_and_private_group_posts_sync_after_acceptance() {
    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author, None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author, None, true).unwrap();

    let blog = alice.blogs().unwrap().remove(0);
    alice
        .share_with_contact(alice_contact.id, ShareTarget::Blog(blog.id))
        .unwrap();
    let group = alice.create_private_group("shared group", &[]).unwrap();
    alice
        .share_with_contact(alice_contact.id, ShareTarget::PrivateGroup(group.id))
        .unwrap();
    let mut invites = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut invites)
        .unwrap();
    bob.read_sync_stream(std::io::Cursor::new(invites)).unwrap();
    let invitations = bob.sharing_invitations().unwrap();
    assert_eq!(invitations.len(), 2);
    for invitation in invitations {
        bob.respond_to_sharing_invitation(invitation.id, true)
            .unwrap();
    }

    let blog_post = alice.create_blog_post(blog.id, "synced blog").unwrap();
    let blog_comment = alice
        .create_blog_comment(blog.id, blog_post.id, "synced comment")
        .unwrap();
    let group_message = alice
        .send_private_group_message(group.id, "synced group", None)
        .unwrap();
    let mut blog_stream = Vec::new();
    alice
        .write_group_sync_stream(blog.id, &mut blog_stream)
        .unwrap();
    assert_eq!(
        bob.read_group_sync_stream(std::io::Cursor::new(blog_stream))
            .unwrap(),
        2
    );
    assert_eq!(bob.blog_posts(blog.id).unwrap()[0].id, blog_post.id);
    let comments = bob.blog_comments(blog.id).unwrap();
    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0].id, blog_comment.id);
    assert_eq!(comments[0].text.as_deref(), Some("synced comment"));
    let mut group_stream = Vec::new();
    alice
        .write_group_sync_stream(group.id, &mut group_stream)
        .unwrap();
    assert_eq!(
        bob.read_group_sync_stream(std::io::Cursor::new(group_stream))
            .unwrap(),
        1
    );
    assert_eq!(
        bob.private_group_messages(group.id).unwrap()[0].id,
        group_message.id
    );
    let _ = bob_contact;
}

#[test]
fn sharing_wire_uses_java_message_shape_and_contact_group() {
    use bramble_sync::SyncRecordReader;
    use briar_api::ShareTarget;

    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author.clone(), None, true).unwrap();
    bob.add_contact(alice_author.clone(), None, true).unwrap();
    let forum = alice.create_forum("wire forum").unwrap();
    alice
        .share_with_contact(alice_contact.id, ShareTarget::Forum(forum.id))
        .unwrap();

    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    let mut reader = SyncRecordReader::new(stream.as_slice());
    assert!(reader.has_versions().unwrap());
    reader.read_versions().unwrap();
    assert!(reader.has_offer().unwrap());
    reader.read_offer().unwrap();
    assert!(reader.has_message().unwrap());
    let message = reader.read_message().unwrap();
    let body = bramble_bdf::decode_exact(message.body()).unwrap();
    let bramble_bdf::Value::List(items) = body else {
        panic!("expected list");
    };
    assert!(matches!(items[0], bramble_bdf::Value::Int(0)));
    assert!(matches!(items[1], bramble_bdf::Value::Null));
    let bramble_bdf::Value::List(descriptor) = &items[2] else {
        panic!("expected descriptor list");
    };
    assert!(matches!(&descriptor[0], bramble_bdf::Value::String(name) if name == "wire forum"));
    assert!(matches!(&descriptor[1], bramble_bdf::Value::Raw(salt) if salt.len() == 32));
    assert!(matches!(items[3], bramble_bdf::Value::Null));

    let mut ids = [*alice_author.id(), *bob_author.id()];
    ids.sort();
    let descriptor = bramble_bdf::to_vec(&bramble_bdf::Value::List(vec![
        bramble_bdf::Value::Raw(ids[0].as_bytes().to_vec()),
        bramble_bdf::Value::Raw(ids[1].as_bytes().to_vec()),
    ]));
    let client_id = bramble_sync::ClientId::new("org.briarproject.briar.forum.sharing").unwrap();
    let expected_group = bramble_sync::GroupFactory::new()
        .create_group(&client_id, 0, &descriptor)
        .unwrap();
    assert_eq!(*message.group_id(), *expected_group.id());
    assert_ne!(*message.group_id(), forum.id);
}

#[test]
fn sharing_state_transitions_follow_java_semantics() {
    use briar_api::{ShareTarget, SharingState};

    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author, None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author, None, true).unwrap();
    let forum = alice.create_forum("state forum").unwrap();
    let target = ShareTarget::Forum(forum.id);

    alice.share_with_contact(alice_contact.id, target).unwrap();
    assert_eq!(
        alice.sharing_state(alice_contact.id, target).unwrap(),
        SharingState::RemoteInvited
    );

    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    bob.read_sync_stream(std::io::Cursor::new(stream)).unwrap();
    assert_eq!(
        bob.sharing_state(bob_contact.id, target).unwrap(),
        SharingState::LocalInvited
    );

    let invitation = bob.sharing_invitations().unwrap().remove(0);
    bob.respond_to_sharing_invitation(invitation.id, true)
        .unwrap();
    assert_eq!(
        bob.sharing_state(bob_contact.id, target).unwrap(),
        SharingState::Sharing
    );

    let mut response = Vec::new();
    bob.write_sync_stream(bob_contact.id, &mut response)
        .unwrap();
    alice
        .read_sync_stream(std::io::Cursor::new(response))
        .unwrap();
    assert_eq!(
        alice.sharing_state(alice_contact.id, target).unwrap(),
        SharingState::Sharing
    );
}

#[test]
fn private_group_join_signature_membership_syncs() {
    use briar_api::ShareTarget;

    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author.clone(), None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author, None, true).unwrap();
    let group = alice.create_private_group("join group", &[]).unwrap();
    alice
        .share_with_contact(alice_contact.id, ShareTarget::PrivateGroup(group.id))
        .unwrap();

    let mut invite_stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut invite_stream)
        .unwrap();
    bob.read_sync_stream(std::io::Cursor::new(invite_stream))
        .unwrap();
    let invitation = bob.sharing_invitations().unwrap().remove(0);
    assert!(invitation.creator_signature.is_some());
    bob.respond_to_sharing_invitation(invitation.id, true)
        .unwrap();
    let bob_group = bob.private_group(group.id).unwrap();
    assert!(bob_group.members.contains(bob_author.id()));

    let mut join_stream = Vec::new();
    bob.write_group_sync_stream(group.id, &mut join_stream)
        .unwrap();
    assert_eq!(
        alice
            .read_group_sync_stream(std::io::Cursor::new(join_stream))
            .unwrap(),
        1
    );
    let alice_group = alice.private_group(group.id).unwrap();
    assert!(alice_group.members.contains(bob_author.id()));
    let _ = bob_contact;
}
