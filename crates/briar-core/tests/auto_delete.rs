use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bramble_api::Clock;
use bramble_core::BrambleCore;
use briar_api::{Author, BriarClient, BriarError, BriarEvent, EventListener};
use briar_core::InMemoryBriar;

#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn new(now: u64) -> Self {
        Self(Arc::new(AtomicU64::new(now)))
    }

    fn advance(&self, millis: u64) {
        self.0.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn current_time_millis(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Recorder(Arc<Mutex<Vec<BriarEvent>>>);

impl EventListener for Recorder {
    fn on_event(&self, event: &BriarEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

fn client_with_clock(clock: &TestClock) -> InMemoryBriar {
    InMemoryBriar::with_core("alice", BrambleCore::with_clock(Arc::new(clock.clone()))).unwrap()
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
fn auto_delete_purges_expired_messages_and_emits_events() {
    let clock = TestClock::new(1_000_000);
    let client = client_with_clock(&clock);
    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let contact = client.add_contact(bob, None, false).unwrap();
    assert_eq!(contact.auto_delete_ms, None);

    let events = Arc::new(Mutex::new(Vec::new()));
    let _subscription = client.subscribe(Arc::new(Recorder(Arc::clone(&events))));
    let contact = client.set_auto_delete(contact.id, Some(1_000)).unwrap();
    assert_eq!(contact.auto_delete_ms, Some(1_000));

    let first = client.send_message(contact.id, "first").unwrap();
    let second = client.send_message(contact.id, "second").unwrap();
    assert!(matches!(
        client.set_auto_delete(contact.id, Some(0)),
        Err(BriarError::InvalidArgument(_))
    ));
    assert_eq!(client.messages(contact.id).unwrap().len(), 2);

    clock.advance(1_002);
    let messages = client.messages(contact.id).unwrap();
    assert!(messages.is_empty());
    assert_eq!(client.conversations().unwrap()[0].last_message_at, None);

    let events = events.lock().unwrap();
    let removed: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            BriarEvent::ConversationMessageRemoved { message_id, .. } => Some(*message_id),
            _ => None,
        })
        .collect();
    assert_eq!(removed.len(), 2);
    assert!(removed.contains(&first.id));
    assert!(removed.contains(&second.id));
}

#[test]
fn disabling_auto_delete_stops_purging() {
    let clock = TestClock::new(5_000);
    let client = client_with_clock(&clock);
    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let contact = client.add_contact(bob, None, false).unwrap();
    client.set_auto_delete(contact.id, Some(100)).unwrap();
    let message = client.send_message(contact.id, "keep").unwrap();
    client.set_auto_delete(contact.id, None).unwrap();
    clock.advance(1_000);
    assert_eq!(client.messages(contact.id).unwrap(), vec![message]);
}

#[test]
fn auto_delete_policy_survives_encrypted_reopen() {
    let path = std::env::temp_dir().join(format!(
        "briar-auto-delete-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let client = InMemoryBriar::open(&path, "alice", "password").unwrap();
    client.start().unwrap();
    let bob = remote_author(&client, "bob");
    let contact = client.add_contact(bob, None, false).unwrap();
    client.set_auto_delete(contact.id, Some(3_600_000)).unwrap();
    let message = client.send_message(contact.id, "expire me").unwrap();
    drop(client);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    let contact = reopened.contact(contact.id).unwrap();
    assert_eq!(contact.auto_delete_ms, Some(3_600_000));
    assert_eq!(reopened.messages(contact.id).unwrap(), vec![message]);
    std::fs::remove_file(path).unwrap();
}
