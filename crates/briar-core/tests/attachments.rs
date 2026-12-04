use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{AttachmentHeader, BriarClient, BriarError};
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
fn local_attachment_round_trip_and_message_reference() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, false).unwrap();

    let attachment = alice
        .add_attachment(contact.id, "image/png", b"PNG-DATA")
        .unwrap();
    assert_eq!(attachment.header.content_type, "image/png");
    assert_eq!(attachment.contact_id, contact.id);
    assert_eq!(attachment.size, 8);
    assert_eq!(
        alice
            .attachment(contact.id, attachment.header.message_id)
            .unwrap(),
        b"PNG-DATA"
    );

    let message = alice
        .send_message_with_attachments(
            contact.id,
            Some("see attachment"),
            &[attachment.header.message_id],
        )
        .unwrap();
    assert_eq!(message.text, "see attachment");
    assert_eq!(message.attachments, vec![attachment.header.clone()]);
    assert_eq!(alice.messages(contact.id).unwrap(), vec![message.clone()]);
    assert!(alice.capabilities().attachments);

    alice
        .delete_attachment(contact.id, attachment.header.message_id)
        .unwrap();
    assert!(matches!(
        alice.attachment(contact.id, attachment.header.message_id),
        Err(BriarError::NotFound)
    ));
    assert!(matches!(
        alice.send_message_with_attachments(contact.id, None, &[attachment.header.message_id]),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn attachment_validation_and_message_shapes() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, false).unwrap();

    assert!(matches!(
        alice.add_attachment(contact.id, "", b"x"),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.add_attachment(contact.id, "x", &vec![0u8; 33 * 1024]),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.send_message_with_attachments(contact.id, None, &[]),
        Err(BriarError::InvalidArgument(_))
    ));

    let attachment = alice
        .add_attachment(contact.id, "application/octet-stream", b"\x00\x01")
        .unwrap();
    let attachment_only = alice
        .send_message_with_attachments(contact.id, None, &[attachment.header.message_id])
        .unwrap();
    assert!(attachment_only.text.is_empty());
    assert_eq!(attachment_only.attachments.len(), 1);
}

#[test]
fn simplex_sync_transfers_attachment_payloads() {
    let alice = InMemoryBriar::new("alice").unwrap();
    let bob = InMemoryBriar::new("bob").unwrap();
    alice.start().unwrap();
    bob.start().unwrap();
    let alice_author = alice.identity().unwrap().author;
    let bob_author = bob.identity().unwrap().author;
    let alice_contact = alice.add_contact(bob_author, None, true).unwrap();
    let bob_contact = bob.add_contact(alice_author, None, true).unwrap();

    let attachment = alice
        .add_attachment(alice_contact.id, "image/jpeg", b"JPEG-DATA")
        .unwrap();
    let sent = alice
        .send_message_with_attachments(
            alice_contact.id,
            Some("photo"),
            &[attachment.header.message_id],
        )
        .unwrap();

    let mut stream = Vec::new();
    alice
        .write_sync_stream(alice_contact.id, &mut stream)
        .unwrap();
    let imported = bob.read_sync_stream(std::io::Cursor::new(stream)).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].id, sent.id);
    assert_eq!(imported[0].text, "photo");
    assert_eq!(imported[0].attachments.len(), 1);
    assert_eq!(
        imported[0].attachments[0].message_id,
        attachment.header.message_id
    );
    assert_eq!(
        bob.attachment(bob_contact.id, attachment.header.message_id)
            .unwrap(),
        b"JPEG-DATA"
    );
    assert_eq!(bob.messages(bob_contact.id).unwrap(), imported);
}

#[test]
fn attachments_and_headers_survive_encrypted_reopen() {
    let path = std::env::temp_dir().join(format!(
        "briar-attachments-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, false).unwrap();
    let attachment = alice
        .add_attachment(contact.id, "text/plain", b"stored bytes")
        .unwrap();
    let message = alice
        .send_message_with_attachments(contact.id, Some("persist"), &[attachment.header.message_id])
        .unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(
        reopened
            .attachment(contact.id, attachment.header.message_id)
            .unwrap(),
        b"stored bytes"
    );
    let messages = reopened.messages(contact.id).unwrap();
    assert_eq!(messages, vec![message]);
    assert_eq!(
        messages[0].attachments,
        vec![AttachmentHeader {
            message_id: attachment.header.message_id,
            content_type: "text/plain".into(),
        }]
    );
    std::fs::remove_file(path).unwrap();
}
