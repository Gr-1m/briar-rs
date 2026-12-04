use std::sync::{Arc, Mutex};

use briar_api::{
    Author, AuthorId, BriarClient, BriarError, BriarEvent, ContactId, EventListener,
    MAX_PRIVATE_MESSAGE_TEXT_LENGTH,
};
use briar_core::InMemoryBriar;

struct Recorder(Arc<Mutex<Vec<BriarEvent>>>);

impl EventListener for Recorder {
    fn on_event(&self, event: &BriarEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

fn remote_author(client: &InMemoryBriar, name: &str) -> Author {
    let keypair = client.core().crypto().generate_signature_keypair().unwrap();
    client
        .core()
        .authors()
        .create_author(name, *keypair.public_key())
        .unwrap()
}

#[test]
fn lifecycle_identity_and_events() {
    let client = InMemoryBriar::new("alice").unwrap();
    assert!(!client.is_running());
    assert_eq!(client.identity().unwrap().author.name(), "alice");
    assert!(matches!(client.contacts(), Err(BriarError::NotRunning)));

    let events = Arc::new(Mutex::new(Vec::new()));
    let _subscription = client.subscribe(Arc::new(Recorder(Arc::clone(&events))));
    client.start().unwrap();
    assert!(client.is_running());
    assert!(matches!(client.start(), Err(BriarError::AlreadyRunning)));
    client.stop().unwrap();
    assert!(!client.is_running());
    assert!(matches!(client.stop(), Err(BriarError::NotRunning)));

    let events = events.lock().unwrap();
    assert!(matches!(events[0], BriarEvent::IdentityReady(_)));
    assert_eq!(events[1], BriarEvent::CoreStarted);
    assert_eq!(events[2], BriarEvent::CoreStopped);
}

#[test]
fn contact_conversation_and_message_flow() {
    let client = InMemoryBriar::new("alice").unwrap();
    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let events = Arc::new(Mutex::new(Vec::new()));
    let _subscription = client.subscribe(Arc::new(Recorder(Arc::clone(&events))));

    let contact = client
        .add_contact(bob.clone(), Some("Bobby".into()), true)
        .unwrap();
    assert_eq!(contact.id, ContactId::new(1));
    assert_eq!(contact.alias.as_deref(), Some("Bobby"));
    assert_eq!(contact.author, bob);
    assert_eq!(client.contacts().unwrap(), vec![contact.clone()]);
    assert_eq!(client.contact(contact.id).unwrap(), contact);

    let conversations = client.conversations().unwrap();
    assert_eq!(conversations.len(), 1);
    assert_eq!(conversations[0].contact_id, contact.id);
    assert_eq!(conversations[0].last_message_at, None);
    assert_eq!(conversations[0].unread_count, 0);

    let message = client.send_message(contact.id, "hello").unwrap();
    assert_eq!(message.text, "hello");
    assert!(message.local);
    assert!(message.read);
    assert!(message.timestamp > 0);
    assert_eq!(message.group_id, conversations[0].group_id);
    assert_eq!(client.messages(contact.id).unwrap(), vec![message.clone()]);

    let conversations = client.conversations().unwrap();
    assert_eq!(conversations[0].last_message_at, Some(message.timestamp));

    client.mark_read(contact.id, message.id, false).unwrap();
    assert!(!client.messages(contact.id).unwrap()[0].read);
    client.mark_read(contact.id, message.id, true).unwrap();
    assert!(client.messages(contact.id).unwrap()[0].read);

    {
        let events = events.lock().unwrap();
        assert!(events
            .iter()
            .any(|event| matches!(event, BriarEvent::ContactAdded(c) if c.id == contact.id)));
        assert!(events.iter().any(|event| matches!(event,
            BriarEvent::ConversationMessageAdded(m) if m.id == message.id)));
        assert!(events.iter().any(|event| matches!(event,
            BriarEvent::ConversationMessageRead { message_id, .. } if *message_id == message.id)));
    }

    client.remove_contact(contact.id).unwrap();
    assert!(client.contacts().unwrap().is_empty());
    assert!(matches!(
        client.contact(contact.id),
        Err(BriarError::NotFound)
    ));
    let events = events.lock().unwrap();
    assert!(events
        .iter()
        .any(|event| matches!(event, BriarEvent::ContactRemoved(id) if *id == contact.id)));
}

#[test]
fn duplicate_and_invalid_contacts_are_rejected() {
    let client = InMemoryBriar::new("alice").unwrap();
    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let contact = client.add_contact(bob.clone(), None, false).unwrap();
    assert!(matches!(
        client.add_contact(bob.clone(), None, false),
        Err(BriarError::Conflict(_))
    ));

    let bad_id = Author::new(
        AuthorId::from_bytes([0; 32]),
        1,
        "mallory",
        *bob.public_key(),
    )
    .unwrap();
    assert!(matches!(
        client.add_contact(bad_id, None, false),
        Err(BriarError::InvalidArgument(_))
    ));

    let too_long_alias = "a".repeat(51);
    assert!(matches!(
        client.add_contact(remote_author(&client, "carol"), Some(too_long_alias), false),
        Err(BriarError::InvalidArgument(_))
    ));

    assert!(matches!(
        client.remove_contact(ContactId::new(999)),
        Err(BriarError::NotFound)
    ));
    assert!(matches!(
        client.send_message(ContactId::new(999), "hello"),
        Err(BriarError::NotFound)
    ));
    assert!(client.send_message(contact.id, "hello").is_ok());
}

#[test]
fn message_text_limit_is_enforced() {
    let client = InMemoryBriar::new("alice").unwrap();
    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let contact = client.add_contact(bob, None, false).unwrap();
    assert!(client
        .send_message(contact.id, &"a".repeat(MAX_PRIVATE_MESSAGE_TEXT_LENGTH))
        .is_ok());
    assert!(matches!(
        client.send_message(contact.id, &"a".repeat(MAX_PRIVATE_MESSAGE_TEXT_LENGTH + 1)),
        Err(BriarError::InvalidArgument(_))
    ));
}

#[test]
fn client_is_object_safe() {
    let client: Arc<dyn BriarClient> = Arc::new(InMemoryBriar::new("alice").unwrap());
    client.start().unwrap();
    assert_eq!(client.identity().unwrap().author.name(), "alice");
}

#[test]
fn capabilities_and_contact_updates_are_contractual() {
    let client = InMemoryBriar::new("alice").unwrap();
    let capabilities = client.capabilities();
    assert!(capabilities.messaging);
    assert!(capabilities.attachments);
    assert!(capabilities.blogs);
    assert!(capabilities.forums);
    assert!(capabilities.private_groups);
    assert!(capabilities.introductions);
    assert!(!capabilities.persistence);

    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let contact = client.add_contact(bob, Some("B".into()), false).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let _subscription = client.subscribe(Arc::new(Recorder(Arc::clone(&events))));

    let updated = client
        .set_contact_alias(contact.id, Some("Robert".into()))
        .unwrap();
    assert_eq!(updated.alias.as_deref(), Some("Robert"));
    let updated = client.set_contact_verified(contact.id, true).unwrap();
    assert!(updated.verified);
    assert_eq!(client.contact(contact.id).unwrap(), updated);
    assert!(matches!(
        client.set_contact_alias(contact.id, Some(String::new())),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.set_contact_verified(ContactId::new(999), true),
        Err(BriarError::NotFound)
    ));

    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert!(matches!(events[0], BriarEvent::ContactUpdated(_)));
    assert!(matches!(events[1], BriarEvent::ContactUpdated(_)));
}

fn temp_store_path() -> std::path::PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("briar-client-{nanos}.dat"))
}

#[test]
fn encrypted_file_core_round_trips_identity_contacts_and_messages() {
    let path = temp_store_path();
    let first = InMemoryBriar::open(&path, "alice", "password").unwrap();
    first.start().unwrap();
    let identity = first.identity().unwrap();
    let bob = remote_author(&first, "bob");
    let contact = first
        .add_contact(bob.clone(), Some("Bobby".into()), true)
        .unwrap();
    let message = first.send_message(contact.id, "persisted hello").unwrap();
    drop(first);

    let plaintext = std::fs::read(&path).unwrap();
    assert!(!plaintext.windows(5).any(|window| window == b"alice"));
    assert!(!plaintext
        .windows(16)
        .any(|window| window == b"persisted hello"));

    let second = InMemoryBriar::open(&path, "ignored", "password").unwrap();
    assert_eq!(second.identity().unwrap(), identity);
    assert!(matches!(second.contacts(), Err(BriarError::NotRunning)));
    second.start().unwrap();
    assert_eq!(second.contacts().unwrap(), vec![contact.clone()]);
    assert_eq!(second.messages(contact.id).unwrap(), vec![message.clone()]);
    let next = second.send_message(contact.id, "after restart").unwrap();
    assert_eq!(next.contact_id, contact.id);
    assert_eq!(second.messages(contact.id).unwrap().len(), 2);
    drop(second);

    assert!(InMemoryBriar::open(&path, "alice", "wrong").is_err());
    let third = InMemoryBriar::open(&path, "alice", "password").unwrap();
    third.start().unwrap();
    assert_eq!(third.messages(contact.id).unwrap().len(), 2);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn simplex_sync_imports_messages_and_updates_unread_state() {
    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();

    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author.clone(), None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author.clone(), None, true).unwrap();
    assert_eq!(
        alice.conversations().unwrap()[0].group_id,
        bob.conversations().unwrap()[0].group_id
    );

    let events = Arc::new(Mutex::new(Vec::new()));
    let _subscription = bob.subscribe(Arc::new(Recorder(Arc::clone(&events))));

    let sent = alice.send_message(alice_contact.id, "hello bob").unwrap();
    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    let imported = bob.read_sync_stream(std::io::Cursor::new(stream)).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].id, sent.id);
    assert_eq!(imported[0].text, "hello bob");
    assert!(!imported[0].local);
    assert!(!imported[0].read);
    assert_eq!(bob.messages(bob_contact.id).unwrap(), imported);
    assert_eq!(bob.conversations().unwrap()[0].unread_count, 1);
    assert!(events.lock().unwrap().iter().any(|event| matches!(
        event,
        BriarEvent::ConversationMessageAdded(message) if message.id == sent.id
    )));

    bob.mark_read(bob_contact.id, sent.id, true).unwrap();
    assert_eq!(bob.conversations().unwrap()[0].unread_count, 0);

    // Re-importing the same stream is idempotent.
    let mut duplicate_stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut duplicate_stream)
        .unwrap();
    assert!(bob
        .read_sync_stream(std::io::Cursor::new(duplicate_stream))
        .unwrap()
        .is_empty());

    let reply = bob.send_message(bob_contact.id, "hello alice").unwrap();
    let mut reply_stream = Vec::new();
    bob.write_sync_stream(bob_contact.id, &mut reply_stream)
        .unwrap();
    let imported = alice
        .read_sync_stream(std::io::Cursor::new(reply_stream))
        .unwrap();
    assert_eq!(imported[0].id, reply.id);
    assert_eq!(imported[0].text, "hello alice");
    assert_eq!(imported[0].contact_id, alice_contact.id);
}

#[test]
fn simplex_sync_runs_over_encrypted_transport_stream() {
    use bramble_crypto::SecretKey;
    use bramble_transport::stream::{FrameDecrypter, FrameEncrypter, StreamReader, StreamWriter};

    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author, None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author, None, true).unwrap();
    alice
        .send_message(alice_contact.id, "over encrypted stream")
        .unwrap();

    let header_key = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let frame_key = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let nonce = [0x33u8; 24];
    let encrypter = FrameEncrypter::new(Vec::new(), 7, None, nonce, header_key, frame_key);
    let mut transport_writer = StreamWriter::new(encrypter);
    alice
        .write_sync_stream(alice_contact.id, &mut transport_writer)
        .unwrap();
    transport_writer.finish().unwrap();
    let bytes = transport_writer.into_inner().into_inner();
    assert!(!bytes.is_empty());

    let decrypter = FrameDecrypter::new(
        std::io::Cursor::new(bytes),
        7,
        SecretKey::from_slice(&[0x11; 32]).unwrap(),
    );
    let transport_reader = StreamReader::new(decrypter);
    let imported = bob.read_sync_stream(transport_reader).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].text, "over encrypted stream");
    assert_eq!(imported[0].contact_id, bob_contact.id);
}
