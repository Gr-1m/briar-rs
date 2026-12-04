use std::io::{Cursor, Read, Write};

use bramble_crypto::SecretKey;
use bramble_transport::keys::{encode_tag, TransportId, PROTOCOL_VERSION};
use bramble_transport::manager::{handshake_manager, rotation_manager};
use bramble_transport::stream::{FrameDecrypter, FrameEncrypter, StreamReader, StreamWriter};

fn transport() -> TransportId {
    TransportId::new("lan").unwrap()
}

#[test]
fn outgoing_context_matches_peer_incoming_keys() {
    let root = SecretKey::new([0x11; 32]);
    let mut alice = handshake_manager(transport(), &root, 1, true).unwrap();
    let bob = handshake_manager(transport(), &root, 1, false).unwrap();
    assert!(alice.is_handshake_mode());
    assert_eq!(alice.is_alice(), Some(true));
    assert_eq!(bob.is_alice(), Some(false));

    let context = alice.next_outgoing_stream().unwrap();
    assert_eq!(context.stream_number, 0);
    assert_eq!(
        context.tag,
        encode_tag(alice.current_outgoing_keys().tag_key(), PROTOCOL_VERSION, 0).unwrap()
    );
    assert_eq!(
        alice.current_outgoing_keys().tag_key(),
        bob.current_incoming_keys().tag_key()
    );
    assert_eq!(
        context.header_key,
        *bob.current_incoming_keys().header_key()
    );
    let second = alice.next_outgoing_stream().unwrap();
    assert_eq!(second.stream_number, 1);
}

#[test]
fn managed_context_drives_stream_encryption() {
    let root = SecretKey::new([0x22; 32]);
    let mut alice = handshake_manager(transport(), &root, 1, true).unwrap();
    let bob = handshake_manager(transport(), &root, 1, false).unwrap();
    let context = alice.next_outgoing_stream().unwrap();

    let encrypter = FrameEncrypter::new(
        Vec::new(),
        context.stream_number,
        None,
        context.stream_header_nonce,
        context.header_key,
        context.frame_key,
    );
    let mut writer = StreamWriter::new(encrypter);
    writer.write_all(b"managed stream").unwrap();
    writer.finish().unwrap();
    let bytes = writer.into_inner().into_inner();

    let decrypter = FrameDecrypter::new(
        Cursor::new(bytes),
        context.stream_number,
        SecretKey::new(*bob.current_incoming_keys().header_key().as_bytes()),
    );
    let mut reader = StreamReader::new(decrypter);
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext).unwrap();
    assert_eq!(plaintext, b"managed stream");
}

#[test]
fn rotation_advances_time_and_resets_stream_counter() {
    let root = SecretKey::new([0x33; 32]);
    let alice = handshake_manager(transport(), &root, 1, true).unwrap();
    let mut alice = alice.rotate(3).unwrap();
    assert_eq!(alice.time_period(), 3);
    assert_eq!(alice.next_outgoing_stream().unwrap().stream_number, 0);

    let rotation = rotation_manager(transport(), &root, 3, false, true).unwrap();
    assert!(!rotation.is_handshake_mode());
    assert_eq!(rotation.time_period(), 3);
}
