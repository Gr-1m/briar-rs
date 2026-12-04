use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::BriarClient;
use briar_core::InMemoryBriar;

fn temp_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "briar-sqlcipher-{}.db",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn remote_author(client: &InMemoryBriar, name: &str) -> briar_api::Author {
    let keypair = client.core().crypto().generate_signature_keypair().unwrap();
    client
        .core()
        .authors()
        .create_author(name, *keypair.public_key())
        .unwrap()
}

#[test]
fn sqlcipher_core_round_trip_and_wrong_password() {
    let path = temp_path();
    let alice = InMemoryBriar::open_sqlcipher(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let bob = remote_author(&alice, "bob");
    let contact = alice.add_contact(bob, None, true).unwrap();
    let message = alice.send_message(contact.id, "sqlcipher message").unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open_sqlcipher(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.messages(contact.id).unwrap(), vec![message]);
    assert!(InMemoryBriar::open_sqlcipher(&path, "alice", "wrong").is_err());
    std::fs::remove_file(path).unwrap();
}
