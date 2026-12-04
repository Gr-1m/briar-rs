use std::collections::BTreeSet;
use std::os::unix::net::UnixStream;
use std::thread;

use bramble_sync::{
    run_duplex_session, ClientId, Error, GroupFactory, Message, MessageFactory, SyncSessionResult,
};

fn group() -> bramble_sync::Group {
    GroupFactory::new()
        .create_group(&ClientId::new("test.client").unwrap(), 1, b"session-test")
        .unwrap()
}

fn message(group: &bramble_sync::Group, timestamp: u64, body: &[u8]) -> Message {
    MessageFactory::new()
        .create_message(group.id(), timestamp, body)
        .unwrap()
}

fn run_pair(
    alice_messages: Vec<Message>,
    bob_messages: Vec<Message>,
) -> (
    Result<SyncSessionResult, Error>,
    Result<SyncSessionResult, Error>,
) {
    let (alice_stream, bob_stream) = UnixStream::pair().unwrap();
    let alice_reader = alice_stream.try_clone().unwrap();
    let bob_reader = bob_stream.try_clone().unwrap();
    let alice_thread = thread::spawn(move || {
        run_duplex_session(
            alice_reader,
            alice_stream,
            &alice_messages,
            bramble_sync::SUPPORTED_VERSIONS,
        )
    });
    let bob_result = run_duplex_session(
        bob_reader,
        bob_stream,
        &bob_messages,
        bramble_sync::SUPPORTED_VERSIONS,
    );
    (alice_thread.join().unwrap(), bob_result)
}

fn ids(result: &SyncSessionResult) -> BTreeSet<[u8; 32]> {
    result
        .received
        .iter()
        .map(|message| *message.id().as_bytes())
        .collect()
}

#[test]
fn duplex_session_exchanges_only_missing_messages() {
    let group = group();
    let shared = message(&group, 1, b"shared");
    let alice_message = message(&group, 2, b"from alice");
    let bob_message = message(&group, 3, b"from bob");

    let (alice_result, bob_result) = run_pair(
        vec![alice_message.clone(), shared.clone()],
        vec![bob_message.clone(), shared.clone()],
    );
    let alice_result = alice_result.unwrap();
    let bob_result = bob_result.unwrap();

    assert_eq!(
        ids(&alice_result),
        BTreeSet::from([*bob_message.id().as_bytes()])
    );
    assert_eq!(
        ids(&bob_result),
        BTreeSet::from([*alice_message.id().as_bytes()])
    );
    assert_eq!(alice_result.requested, vec![*bob_message.id()]);
    assert_eq!(bob_result.requested, vec![*alice_message.id()]);
    assert_eq!(alice_result.sent, vec![*alice_message.id()]);
    assert_eq!(bob_result.sent, vec![*bob_message.id()]);
    assert_eq!(alice_result.acknowledged, alice_result.sent);
    assert_eq!(bob_result.acknowledged, bob_result.sent);
    assert!(alice_result.peer_offer.contains(shared.id()));
}

#[test]
fn duplex_session_with_identical_history_finishes_without_requests() {
    let group = group();
    let shared = message(&group, 1, b"shared");

    let (alice_result, bob_result) = run_pair(vec![shared.clone()], vec![shared]);
    let alice_result = alice_result.unwrap();
    let bob_result = bob_result.unwrap();

    assert!(alice_result.requested.is_empty());
    assert!(bob_result.requested.is_empty());
    assert!(alice_result.received.is_empty());
    assert!(bob_result.received.is_empty());
    assert!(alice_result.sent.is_empty());
    assert!(bob_result.sent.is_empty());
    assert!(alice_result.acknowledged.is_empty());
    assert!(bob_result.acknowledged.is_empty());
}

#[test]
fn duplex_session_supports_one_sided_history() {
    let group = group();
    let shared = message(&group, 1, b"shared");
    let extra = message(&group, 2, b"only alice");

    let (alice_result, bob_result) =
        run_pair(vec![shared.clone(), extra.clone()], vec![shared.clone()]);
    let alice_result = alice_result.unwrap();
    let bob_result = bob_result.unwrap();

    assert!(alice_result.requested.is_empty());
    assert!(alice_result.received.is_empty());
    assert_eq!(ids(&bob_result), BTreeSet::from([*extra.id().as_bytes()]));
    assert_eq!(bob_result.requested, vec![*extra.id()]);
    assert_eq!(alice_result.sent, vec![*extra.id()]);
    assert_eq!(alice_result.acknowledged, alice_result.sent);
    assert!(bob_result.sent.is_empty());
    assert!(bob_result.acknowledged.is_empty());
}

#[test]
fn duplex_session_rejects_missing_version_intersection() {
    let group = group();
    let shared = message(&group, 1, b"shared");
    let (alice_stream, bob_stream) = UnixStream::pair().unwrap();
    let alice_reader = alice_stream.try_clone().unwrap();
    let bob_reader = bob_stream.try_clone().unwrap();
    let bob_shared = shared.clone();
    let alice_thread =
        thread::spawn(move || run_duplex_session(alice_reader, alice_stream, &[shared], &[0]));
    let bob_result = run_duplex_session(bob_reader, bob_stream, &[bob_shared], &[1]);
    let alice_result = alice_thread.join().unwrap();
    assert!(matches!(alice_result, Err(Error::UnsupportedVersion)));
    assert!(matches!(bob_result, Err(Error::UnsupportedVersion)));
}
