use std::sync::{Arc, Mutex};

use bramble_api::{AuthorFactory, Event, EventBus, EventListener};
use bramble_core::event::BroadcastEventBus;
use bramble_core::identity::DefaultAuthorFactory;
use bramble_core::BrambleCore;
use bramble_crypto::SignatureKeyPair;
use bramble_sync::ClientId;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Clone, Debug)]
struct TestEvent(String);

struct RecordingListener(Arc<Mutex<Vec<String>>>);

impl EventListener for RecordingListener {
    fn event_occurred(&self, event: &dyn Event) {
        if let Some(event) = event.as_any().downcast_ref::<TestEvent>() {
            self.0.lock().unwrap().push(event.0.clone());
        }
    }
}

#[test]
fn event_bus_subscribes_broadcasts_and_unsubscribes() {
    let bus = BroadcastEventBus::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let listener = Arc::new(RecordingListener(Arc::clone(&events)));
    let subscription = bus.subscribe(listener);
    bus.broadcast(Arc::new(TestEvent("one".into())));
    assert_eq!(&*events.lock().unwrap(), &["one"]);

    subscription.unsubscribe();
    bus.broadcast(Arc::new(TestEvent("two".into())));
    assert_eq!(&*events.lock().unwrap(), &["one"]);
}

#[test]
fn event_bus_removes_listener_when_subscription_drops() {
    let bus = BroadcastEventBus::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let listener = Arc::new(RecordingListener(Arc::clone(&events)));
    {
        let _subscription = bus.subscribe(listener);
        bus.broadcast(Arc::new(TestEvent("one".into())));
    }
    bus.broadcast(Arc::new(TestEvent("two".into())));
    assert_eq!(&*events.lock().unwrap(), &["one"]);
}

#[test]
fn clock_and_random_are_usable() {
    let core = BrambleCore::new();
    assert!(core.clock().current_time_millis() > 0);
    let mut bytes = [0u8; 32];
    core.random().fill_bytes(&mut bytes).unwrap();
    assert!(bytes.iter().any(|byte| *byte != 0));
}

#[test]
fn author_factory_matches_java_vector() {
    let keypair = SignatureKeyPair::from_seed(&[1; 32]);
    assert_eq!(
        keypair.public_key().as_bytes().as_slice(),
        hex("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c")
    );
    let factory = DefaultAuthorFactory::new();
    let author = factory
        .create_author("alice", *keypair.public_key())
        .unwrap();
    assert_eq!(
        author.id().as_bytes().as_slice(),
        hex("c1bd41ef95f0cd0cdd186c9977d716175dbbe9f81e0384a6f4f330a79b81bd85")
    );
    assert_eq!(author.name(), "alice");
    assert_eq!(author.format_version(), 1);
    assert_eq!(author.public_key(), keypair.public_key());
    assert!(matches!(
        factory.create_author("", *keypair.public_key()),
        Err(bramble_api::IdentityError::InvalidName)
    ));
    assert!(matches!(
        factory.create_author(&"a".repeat(51), *keypair.public_key()),
        Err(bramble_api::IdentityError::InvalidName)
    ));
}

#[test]
fn local_author_and_identity_are_consistent() {
    let core = BrambleCore::new();
    let local = core.authors().create_local_author("alice").unwrap();
    assert_eq!(local.author().name(), "alice");
    let identity = core.identities().create_identity("bob", 1234).unwrap();
    assert_eq!(identity.author().name(), "bob");
    assert_eq!(identity.created_at(), 1234);
    assert_eq!(
        identity.local_author().keypair().public_key(),
        identity.author().public_key()
    );
    assert_eq!(
        identity.handshake_keypair().public_key().as_bytes().len(),
        32
    );
}

#[test]
fn crypto_service_delegates_and_round_trips() {
    let core = BrambleCore::new();
    let keypair = core.crypto().generate_signature_keypair().unwrap();
    let signature = core.crypto().sign("label", b"message", &keypair).unwrap();
    assert!(core
        .crypto()
        .verify_signature(&signature, "label", b"message", keypair.public_key())
        .unwrap());
    assert!(!core
        .crypto()
        .verify_signature(&signature, "other", b"message", keypair.public_key())
        .unwrap());

    let id = core.crypto().generate_unique_id().unwrap();
    assert_eq!(id.len(), 32);
    let key = core.crypto().generate_secret_key().unwrap();
    let mac = core.crypto().mac("mac", &key, &[b"input"]).unwrap();
    assert!(core
        .crypto()
        .verify_mac(&mac, "mac", &key, &[b"input"])
        .unwrap());
    assert_eq!(
        core.crypto()
            .derive_key("mac", &key, &[b"input"])
            .unwrap()
            .as_bytes(),
        &mac
    );
}

#[test]
fn sync_factories_are_wired() {
    let core = BrambleCore::new();
    let client = ClientId::new("org.briarproject.test").unwrap();
    let group = core
        .groups()
        .create_group(&client, 1, b"descriptor")
        .unwrap();
    let message = core
        .messages()
        .create_message(group.id(), 42, b"hello")
        .unwrap();
    let raw = core.messages().raw_message(&message);
    assert_eq!(
        core.messages().create_message_from_raw(&raw).unwrap(),
        message
    );
    let hash = core.crypto().hash("test", &[b"input"]).unwrap();
    assert_eq!(hash.len(), 32);
}

#[test]
fn core_composition_exposes_all_ports() {
    let core = BrambleCore::new();
    let _ = core.clock();
    let _ = core.random();
    let _ = core.crypto();
    let _ = core.authors();
    let _ = core.identities();
    let _ = core.messages();
    let _ = core.groups();
    let _ = core.events();
}
