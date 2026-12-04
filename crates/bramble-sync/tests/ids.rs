use bramble_sync::{ClientId, Error, GroupId, MessageId};

fn bytes32(start: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = start.wrapping_add(i as u8);
    }
    bytes
}

#[test]
fn client_id_validates_utf8_length() {
    assert_eq!(
        ClientId::new("org.briarproject.test").unwrap().as_str(),
        "org.briarproject.test"
    );
    assert!(matches!(ClientId::new(""), Err(Error::InvalidClientId)));
    assert!(ClientId::new("a".repeat(100)).is_ok());
    assert!(matches!(
        ClientId::new("a".repeat(101)),
        Err(Error::InvalidClientId)
    ));
    assert!(ClientId::new("é".repeat(50)).is_ok());
    assert!(matches!(
        ClientId::new("é".repeat(51)),
        Err(Error::InvalidClientId)
    ));
}

#[test]
fn client_id_orders_by_java_utf16_code_units() {
    // U+1F600 is encoded in UTF-16 as D83D DE00, which sorts before U+FFFD.
    let emoji = ClientId::new("\u{1F600}").unwrap();
    let replacement = ClientId::new("\u{FFFD}").unwrap();
    assert!(emoji < replacement);
}

#[test]
fn unique_ids_are_32_bytes_and_type_safe() {
    let bytes = bytes32(0);
    let group = GroupId::from_bytes(bytes);
    assert_eq!(group.as_bytes(), &bytes);
    assert_eq!(GroupId::from_slice(&bytes).unwrap(), group);
    assert!(matches!(
        GroupId::from_slice(&bytes[..31]),
        Err(Error::InvalidId)
    ));

    let message = MessageId::from_bytes(bytes32(32));
    assert_eq!(message.as_bytes(), &bytes32(32));
    assert_ne!(message.as_bytes(), group.as_bytes());
    assert!(matches!(
        MessageId::from_slice(&[0; 33]),
        Err(Error::InvalidId)
    ));
}

#[test]
fn id_equality_and_hashing_are_byte_based() {
    use std::collections::HashSet;

    let a = MessageId::from_bytes([1; 32]);
    let b = MessageId::from_bytes([1; 32]);
    let c = MessageId::from_bytes([2; 32]);
    assert_eq!(a, b);
    assert_ne!(a, c);
    let mut set = HashSet::new();
    set.insert(a);
    assert!(set.contains(&b));
    assert!(!set.contains(&c));
}
