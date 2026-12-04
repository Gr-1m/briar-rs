use bramble_sync::{
    ClientId, Error, Group, GroupFactory, Message, MessageFactory, MessageId,
    MAX_GROUP_DESCRIPTOR_LENGTH, MAX_MESSAGE_BODY_LENGTH, MAX_MESSAGE_LENGTH,
    MESSAGE_HEADER_LENGTH,
};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn client() -> ClientId {
    ClientId::new("org.briarproject.test").unwrap()
}

fn golden_group() -> Group {
    GroupFactory::new()
        .create_group(&client(), 1, b"descriptor")
        .unwrap()
}

#[test]
fn group_factory_matches_java_vector() {
    let group = golden_group();
    assert_eq!(
        group.id().as_bytes().as_slice(),
        hex("7b496a2ffdacac75230d9ca078096ba75387386a3dcac315b5e044409cbe0098")
    );
    assert_eq!(group.client_id().as_str(), "org.briarproject.test");
    assert_eq!(group.major_version(), 1);
    assert_eq!(group.descriptor(), b"descriptor");
}

#[test]
fn group_factory_enforces_descriptor_limit() {
    let factory = GroupFactory::new();
    assert!(factory
        .create_group(&client(), 1, &[0u8; MAX_GROUP_DESCRIPTOR_LENGTH])
        .is_ok());
    assert!(matches!(
        factory.create_group(&client(), 1, &[0u8; MAX_GROUP_DESCRIPTOR_LENGTH + 1]),
        Err(Error::PayloadTooLarge)
    ));
}

#[test]
fn group_identity_is_the_id() {
    let a = golden_group();
    let b = Group::new(
        *a.id(),
        ClientId::new("other").unwrap(),
        2,
        b"other descriptor".to_vec(),
    )
    .unwrap();
    assert_eq!(a, b);
}

#[test]
fn message_factory_matches_java_vector() {
    let group = golden_group();
    let message = MessageFactory::new()
        .create_message(group.id(), 1_700_000_000_000, b"hello")
        .unwrap();
    assert_eq!(
        message.id().as_bytes().as_slice(),
        hex("eb0a98998b87a71ddea60ecce3831518725c9165f453f5bfea90f06f6174cf9c")
    );
    assert_eq!(message.group_id(), group.id());
    assert_eq!(message.timestamp(), 1_700_000_000_000);
    assert_eq!(message.body(), b"hello");
    assert_eq!(message.raw_length(), MESSAGE_HEADER_LENGTH + 5);
    assert_eq!(
        MessageFactory::new().raw_message(&message),
        hex(
            "7b496a2ffdacac75230d9ca078096ba75387386a3dcac315b5e044409cbe0098\
             0000018bcfe5680068656c6c6f"
        )
    );
}

#[test]
fn message_factory_parses_raw_message() {
    let raw = hex(
        "7b496a2ffdacac75230d9ca078096ba75387386a3dcac315b5e044409cbe0098\
         0000018bcfe5680068656c6c6f",
    );
    let message = MessageFactory::new().create_message_from_raw(&raw).unwrap();
    assert_eq!(
        message.id().as_bytes().as_slice(),
        hex("eb0a98998b87a71ddea60ecce3831518725c9165f453f5bfea90f06f6174cf9c")
    );
    assert_eq!(message.timestamp(), 1_700_000_000_000);
    assert_eq!(message.body(), b"hello");
    assert_eq!(
        message.group_id().as_bytes().as_slice(),
        hex("7b496a2ffdacac75230d9ca078096ba75387386a3dcac315b5e044409cbe0098")
    );
}

#[test]
fn message_body_limits_are_enforced() {
    let group = golden_group();
    let factory = MessageFactory::new();
    assert!(matches!(
        factory.create_message(group.id(), 1, b""),
        Err(Error::InvalidMessage)
    ));
    assert!(factory
        .create_message(group.id(), 1, &[0u8; MAX_MESSAGE_BODY_LENGTH])
        .is_ok());
    assert!(matches!(
        factory.create_message(group.id(), 1, &[0u8; MAX_MESSAGE_BODY_LENGTH + 1]),
        Err(Error::InvalidMessage)
    ));
    assert!(matches!(
        Message::new(MessageId::from_bytes([1; 32]), *group.id(), 1, Vec::new()),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn raw_message_limits_and_timestamp_are_enforced() {
    let factory = MessageFactory::new();
    assert!(matches!(
        factory.create_message_from_raw(&[0u8; MESSAGE_HEADER_LENGTH]),
        Err(Error::InvalidMessage)
    ));
    assert!(matches!(
        factory.create_message_from_raw(&[0u8; MAX_MESSAGE_LENGTH + 1]),
        Err(Error::InvalidMessage)
    ));

    let mut raw = vec![0u8; MESSAGE_HEADER_LENGTH + 1];
    raw[32..40].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        factory.create_message_from_raw(&raw),
        Err(Error::InvalidTimestamp)
    ));

    let mut raw = vec![0u8; MESSAGE_HEADER_LENGTH + 1];
    raw[32..40].copy_from_slice(&(i64::MAX as u64).to_be_bytes());
    assert!(factory.create_message_from_raw(&raw).is_ok());
}

#[test]
fn message_identity_is_the_id() {
    let group = golden_group();
    let a = MessageFactory::new()
        .create_message(group.id(), 1, b"hello")
        .unwrap();
    let b = Message::new(*a.id(), *group.id(), 999, b"different".to_vec()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn message_factory_round_trips_min_and_max_body() {
    let group = golden_group();
    let factory = MessageFactory::new();
    for body in [vec![0x01], vec![0xAA; MAX_MESSAGE_BODY_LENGTH]] {
        let message = factory.create_message(group.id(), 42, &body).unwrap();
        let raw = factory.raw_message(&message);
        let parsed = factory.create_message_from_raw(&raw).unwrap();
        assert_eq!(parsed, message);
        assert_eq!(parsed.body(), body);
    }
}

#[test]
fn message_timestamp_must_fit_i64() {
    let group = golden_group();
    let factory = MessageFactory::new();
    assert!(matches!(
        factory.create_message(group.id(), u64::MAX, b"x"),
        Err(Error::InvalidTimestamp)
    ));
    assert!(matches!(
        Message::new(
            MessageId::from_bytes([1; 32]),
            *group.id(),
            u64::MAX,
            b"x".to_vec()
        ),
        Err(Error::InvalidTimestamp)
    ));
}
