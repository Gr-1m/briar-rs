use bramble_crypto::{AgreementKeyPair, SecretKey};
use bramble_transport::keys::{
    derive_handshake_keys, derive_handshake_root_key, derive_rotation_keys,
    derive_static_master_key, encode_tag, is_alice, update_transport_keys, IncomingKeys,
    OutgoingKeys, TransportId, TransportKeys, ALICE_HANDSHAKE_HEADER_LABEL,
    ALICE_HANDSHAKE_TAG_LABEL, ALICE_HEADER_LABEL, ALICE_TAG_LABEL, BOB_HANDSHAKE_HEADER_LABEL,
    BOB_HANDSHAKE_TAG_LABEL, BOB_HEADER_LABEL, BOB_TAG_LABEL, CONTACT_ROOT_KEY_LABEL,
    PENDING_CONTACT_ROOT_KEY_LABEL, ROTATE_LABEL, STATIC_MASTER_KEY_LABEL, TAG_LENGTH,
};
use bramble_transport::Error;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key(hex_str: &str) -> SecretKey {
    SecretKey::from_slice(&hex(hex_str)).unwrap()
}

fn assert_key(actual: &SecretKey, expected: &str) {
    assert_eq!(actual.as_bytes().as_slice(), hex(expected));
}

const ROOT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn tid() -> TransportId {
    TransportId::new("test-transport").unwrap()
}

#[test]
fn labels_match_btp() {
    assert_eq!(
        STATIC_MASTER_KEY_LABEL,
        "org.briarproject.bramble.transport/STATIC_MASTER_KEY"
    );
    assert_eq!(
        PENDING_CONTACT_ROOT_KEY_LABEL,
        "org.briarproject.bramble.transport/PENDING_CONTACT_ROOT_KEY"
    );
    assert_eq!(
        CONTACT_ROOT_KEY_LABEL,
        "org.briarproject.bramble.transport/CONTACT_ROOT_KEY"
    );
    assert_eq!(
        ALICE_TAG_LABEL,
        "org.briarproject.bramble.transport/ALICE_TAG_KEY"
    );
    assert_eq!(
        BOB_TAG_LABEL,
        "org.briarproject.bramble.transport/BOB_TAG_KEY"
    );
    assert_eq!(
        ALICE_HEADER_LABEL,
        "org.briarproject.bramble.transport/ALICE_HEADER_KEY"
    );
    assert_eq!(
        BOB_HEADER_LABEL,
        "org.briarproject.bramble.transport/BOB_HEADER_KEY"
    );
    assert_eq!(ROTATE_LABEL, "org.briarproject.bramble.transport/ROTATE");
    assert_eq!(
        ALICE_HANDSHAKE_TAG_LABEL,
        "org.briarproject.bramble.transport/ALICE_HANDSHAKE_TAG_KEY"
    );
    assert_eq!(
        BOB_HANDSHAKE_TAG_LABEL,
        "org.briarproject.bramble.transport/BOB_HANDSHAKE_TAG_KEY"
    );
    assert_eq!(
        ALICE_HANDSHAKE_HEADER_LABEL,
        "org.briarproject.bramble.transport/ALICE_HANDSHAKE_HEADER_KEY"
    );
    assert_eq!(
        BOB_HANDSHAKE_HEADER_LABEL,
        "org.briarproject.bramble.transport/BOB_HANDSHAKE_HEADER_KEY"
    );
    assert_eq!(TAG_LENGTH, 16);
}

#[test]
fn transport_id_validates_utf8_length() {
    assert_eq!(tid().as_str(), "test-transport");
    assert!(TransportId::new("").is_err());
    assert!(TransportId::new("a".repeat(100)).is_ok());
    assert!(TransportId::new("a".repeat(101)).is_err());
    assert!(TransportId::new("é".repeat(50)).is_ok());
    assert!(TransportId::new("é".repeat(51)).is_err());
}

#[test]
fn static_master_key_matches_java_vector() {
    let ours = AgreementKeyPair::from_secret(&[1; 32]);
    let theirs = AgreementKeyPair::from_secret(&[2; 32]);
    assert_eq!(
        ours.public_key().as_bytes().as_slice(),
        hex("a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209")
    );
    assert_eq!(
        theirs.public_key().as_bytes().as_slice(),
        hex("ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59")
    );
    assert!(is_alice(theirs.public_key(), &ours));
    assert!(!is_alice(ours.public_key(), &theirs));

    let master = derive_static_master_key(theirs.public_key(), &ours).unwrap();
    assert_key(
        &master,
        "298392e31edfbea317e734b03a23f80ea222ac22deeb141e22c076ff24c8274a",
    );
    assert_key(
        &derive_handshake_root_key(&master, false).unwrap(),
        "5e1738afe4a480651a4e5d5caae6857fd55e10c2df7f44670d806cac708b8721",
    );
    assert_key(
        &derive_handshake_root_key(&master, true).unwrap(),
        "7e2cf10116c4f9e3768d7cdd0ab6a9fa2173c6983d7436d33ad7aa7f3b4c0c08",
    );
}

#[test]
fn rotation_keys_match_java_vector() {
    let root = key(ROOT);
    let alice = derive_rotation_keys(&tid(), &root, 123, true, true).unwrap();
    assert_key(
        alice.previous_incoming_keys().tag_key(),
        "c643791731dbd90c7342f965b217586742d238f0a13809aeb075650345e02d37",
    );
    assert_key(
        alice.previous_incoming_keys().header_key(),
        "7b70ac1cba29c30e5d5b898e31d59bd35bde91a4e0057fb4bb39437e0df7e1e5",
    );
    assert_key(
        alice.current_incoming_keys().tag_key(),
        "aada8a370eaf9cd50b2cf520a35755e30327da5baedeae018f4e11987b9c1767",
    );
    assert_key(
        alice.current_incoming_keys().header_key(),
        "280141b82ab71d6d59db53e32cd935db69c843018fc9f136cd260c7ccd267010",
    );
    assert_key(
        alice.next_incoming_keys().tag_key(),
        "141a6dae895685fc2ddc8fd4f27ecef8d15359196fa8315f53c30e528a766e48",
    );
    assert_key(
        alice.next_incoming_keys().header_key(),
        "0574a6615aa22b04dc6cdf62035bdfaec3ebb80248a1e61aa93cc8ad720a25f6",
    );
    assert_key(
        alice.current_outgoing_keys().tag_key(),
        "fb586f876fc6be719fd4783826083a00abd6274a634b0837cf9fa0bec2016259",
    );
    assert_key(
        alice.current_outgoing_keys().header_key(),
        "919c8a8ba87c34f4c486afd98e955672185639613a12318d68ae29898c6fbe85",
    );
    assert_eq!(alice.time_period(), 123);
    assert!(!alice.is_handshake_mode());
    assert!(alice.root_key().is_none());
    assert!(alice.is_alice().is_none());

    let bob = derive_rotation_keys(&tid(), &key(ROOT), 123, false, true).unwrap();
    assert_key(
        bob.previous_incoming_keys().tag_key(),
        "f0f06c39e878306e1d7d8f6b5153cb777c3d8ae02dc063f713667c7dc80718f4",
    );
    assert_key(
        bob.previous_incoming_keys().header_key(),
        "3eb6ba8b62a8bd96f2a1a9db13d70a656eaf080be63bbf928ae5253d6790cc9f",
    );
    assert_key(
        bob.current_incoming_keys().tag_key(),
        "fb586f876fc6be719fd4783826083a00abd6274a634b0837cf9fa0bec2016259",
    );
    assert_key(
        bob.current_incoming_keys().header_key(),
        "919c8a8ba87c34f4c486afd98e955672185639613a12318d68ae29898c6fbe85",
    );
    assert_key(
        bob.next_incoming_keys().tag_key(),
        "79f0f0b1c222389561b7899983e5f4ab0afbc997a53d748b7fbfaf44882b2691",
    );
    assert_key(
        bob.next_incoming_keys().header_key(),
        "52de443b4a80cc0353cd46c50ab56c7531bb3205529301c9e842a2222c4fe3ed",
    );
    assert_key(
        bob.current_outgoing_keys().tag_key(),
        "aada8a370eaf9cd50b2cf520a35755e30327da5baedeae018f4e11987b9c1767",
    );
    assert_key(
        bob.current_outgoing_keys().header_key(),
        "280141b82ab71d6d59db53e32cd935db69c843018fc9f136cd260c7ccd267010",
    );
}

#[test]
fn handshake_keys_match_java_vector() {
    let root = key(ROOT);
    let alice = derive_handshake_keys(&tid(), &root, 123, true).unwrap();
    assert_key(
        alice.previous_incoming_keys().tag_key(),
        "0fe883a9479d2a6c0af48cf6115491b7f3e3ac63eb6fc48d70485568ace023de",
    );
    assert_key(
        alice.previous_incoming_keys().header_key(),
        "c404cedd16a59d82938a6186bac4c10261fa6ef426c1cafe0ec4fa16c9f168d2",
    );
    assert_key(
        alice.current_incoming_keys().tag_key(),
        "9abbb48e0af0953b92f49fc3ea655723a0b7bcd65980decfed653765c3dbdc22",
    );
    assert_key(
        alice.current_incoming_keys().header_key(),
        "15135709804590748ab2beb111bf376689d23e3ccaf9255bd865f8b74985fae1",
    );
    assert_key(
        alice.next_incoming_keys().tag_key(),
        "ddeda8e7f2ad817ab5601d4caaa75119af8f8487be5f5fd963d4755557ded98f",
    );
    assert_key(
        alice.next_incoming_keys().header_key(),
        "9fc9571f4f9e86db698a838401d298ed47927d2d6e8cabf398491de606b59bda",
    );
    assert_key(
        alice.current_outgoing_keys().tag_key(),
        "1f3ef79e6dbcf6f55f8b1fed8e98caf9b1a50568bf3b7434dac4f03a4631664b",
    );
    assert_key(
        alice.current_outgoing_keys().header_key(),
        "f15b8b72c41f1c16d669cfade87bdb639fd204bd03065c306fcc060e42f0346a",
    );
    assert!(alice.is_handshake_mode());
    assert!(alice.root_key().is_some());
    assert_eq!(alice.is_alice(), Some(true));

    let bob = derive_handshake_keys(&tid(), &key(ROOT), 123, false).unwrap();
    assert_key(
        bob.previous_incoming_keys().tag_key(),
        "dcd3253fb58ab6e2666bb9ca28b4d4a756ef6901bc89df112401fdf65cef7dd0",
    );
    assert_key(
        bob.previous_incoming_keys().header_key(),
        "d7e0d9ee2fd2b94e61fdd56d4ff96b219c31cdb549baa0542f3a4806b16c4293",
    );
    assert_key(
        bob.current_incoming_keys().tag_key(),
        "1f3ef79e6dbcf6f55f8b1fed8e98caf9b1a50568bf3b7434dac4f03a4631664b",
    );
    assert_key(
        bob.current_incoming_keys().header_key(),
        "f15b8b72c41f1c16d669cfade87bdb639fd204bd03065c306fcc060e42f0346a",
    );
    assert_key(
        bob.next_incoming_keys().tag_key(),
        "f538ab18b0cdc38a80d80a0ad4b2b3d567ccb9d974741a59afdb038a5183cd58",
    );
    assert_key(
        bob.next_incoming_keys().header_key(),
        "6c8c15db3206f4f7d761b4330b21a50a88715548c239d8a0691fd2f716d168a9",
    );
    assert_key(
        bob.current_outgoing_keys().tag_key(),
        "9abbb48e0af0953b92f49fc3ea655723a0b7bcd65980decfed653765c3dbdc22",
    );
    assert_key(
        bob.current_outgoing_keys().header_key(),
        "15135709804590748ab2beb111bf376689d23e3ccaf9255bd865f8b74985fae1",
    );
}

#[test]
fn rotation_keys_are_symmetric_across_periods() {
    let root = key(ROOT);
    let mut alice = derive_rotation_keys(&tid(), &root, 123, true, true).unwrap();
    let mut bob = derive_rotation_keys(&tid(), &key(ROOT), 123, false, true).unwrap();

    assert_matches(alice.current_incoming_keys(), bob.current_outgoing_keys());
    assert_matches(bob.current_incoming_keys(), alice.current_outgoing_keys());

    alice = update_transport_keys(alice, 456).unwrap();
    bob = update_transport_keys(bob, 456).unwrap();
    assert_matches(alice.current_incoming_keys(), bob.current_outgoing_keys());
    assert_matches(bob.current_incoming_keys(), alice.current_outgoing_keys());

    // Alice's previous period matches Bob's current period.
    let alice_456 = update_transport_keys(
        derive_rotation_keys(&tid(), &key(ROOT), 123, true, true).unwrap(),
        456,
    )
    .unwrap();
    let bob_455 = update_transport_keys(
        derive_rotation_keys(&tid(), &key(ROOT), 123, false, true).unwrap(),
        455,
    )
    .unwrap();
    assert_matches(
        alice_456.previous_incoming_keys(),
        bob_455.current_outgoing_keys(),
    );

    // Bob's next period matches Alice's current period.
    assert_matches(
        bob_455.next_incoming_keys(),
        alice_456.current_outgoing_keys(),
    );

    let bob_457 = update_transport_keys(bob_455, 457).unwrap();
    assert_matches(
        bob_457.previous_incoming_keys(),
        alice_456.current_outgoing_keys(),
    );
    assert_matches(
        alice_456.next_incoming_keys(),
        bob_457.current_outgoing_keys(),
    );
}

#[test]
fn handshake_keys_are_symmetric_across_periods() {
    let root = key(ROOT);
    let alice = derive_handshake_keys(&tid(), &root, 123, true).unwrap();
    let bob = derive_handshake_keys(&tid(), &key(ROOT), 123, false).unwrap();
    assert_matches(alice.current_incoming_keys(), bob.current_outgoing_keys());
    assert_matches(bob.current_incoming_keys(), alice.current_outgoing_keys());

    let alice_456 = update_transport_keys(
        derive_handshake_keys(&tid(), &key(ROOT), 123, true).unwrap(),
        456,
    )
    .unwrap();
    let bob_455 = update_transport_keys(
        derive_handshake_keys(&tid(), &key(ROOT), 123, false).unwrap(),
        455,
    )
    .unwrap();
    assert_matches(
        alice_456.previous_incoming_keys(),
        bob_455.current_outgoing_keys(),
    );
    assert_matches(
        bob_455.next_incoming_keys(),
        alice_456.current_outgoing_keys(),
    );
    let bob_457 = update_transport_keys(bob_455, 457).unwrap();
    assert_matches(
        bob_457.previous_incoming_keys(),
        alice_456.current_outgoing_keys(),
    );
    assert_matches(
        alice_456.next_incoming_keys(),
        bob_457.current_outgoing_keys(),
    );
}

fn assert_matches(incoming: &IncomingKeys, outgoing: &OutgoingKeys) {
    assert_eq!(incoming.tag_key().as_bytes(), outgoing.tag_key().as_bytes());
    assert_eq!(
        incoming.header_key().as_bytes(),
        outgoing.header_key().as_bytes()
    );
}

#[test]
fn update_does_not_move_keys_backwards() {
    let root = key(ROOT);
    let rotation = derive_rotation_keys(&tid(), &root, 123, true, true).unwrap();
    let unchanged = update_transport_keys(rotation, 122).unwrap();
    assert_eq!(unchanged.time_period(), 123);
    assert_key(
        unchanged.current_incoming_keys().tag_key(),
        "aada8a370eaf9cd50b2cf520a35755e30327da5baedeae018f4e11987b9c1767",
    );

    let handshake = derive_handshake_keys(&tid(), &key(ROOT), 123, true).unwrap();
    let unchanged = update_transport_keys(handshake, 123).unwrap();
    assert_eq!(unchanged.time_period(), 123);
    assert_eq!(unchanged.is_alice(), Some(true));
}

#[test]
fn update_shifts_keys_by_one_and_two_periods() {
    let root = key(ROOT);
    let k = derive_rotation_keys(&tid(), &root, 123, true, true).unwrap();
    let curr = k.current_incoming_keys().tag_key().as_bytes().to_owned();
    let next = k.next_incoming_keys().tag_key().as_bytes().to_owned();
    let k124 = update_transport_keys(k, 124).unwrap();
    assert_eq!(k124.previous_incoming_keys().tag_key().as_bytes(), &curr);
    assert_eq!(k124.current_incoming_keys().tag_key().as_bytes(), &next);
    assert_eq!(k124.time_period(), 124);

    let k = derive_rotation_keys(&tid(), &key(ROOT), 123, true, true).unwrap();
    let next = k.next_incoming_keys().tag_key().as_bytes().to_owned();
    let k125 = update_transport_keys(k, 125).unwrap();
    assert_eq!(k125.previous_incoming_keys().tag_key().as_bytes(), &next);
    assert_eq!(k125.time_period(), 125);
}

#[test]
fn transport_id_and_root_affect_keys() {
    let root = key(ROOT);
    let other_root = key("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");
    let a = derive_rotation_keys(&tid(), &root, 123, true, true).unwrap();
    let b =
        derive_rotation_keys(&TransportId::new("other").unwrap(), &root, 123, true, true).unwrap();
    let c = derive_rotation_keys(&tid(), &other_root, 123, true, true).unwrap();
    assert_ne!(
        a.current_incoming_keys().tag_key().as_bytes(),
        b.current_incoming_keys().tag_key().as_bytes()
    );
    assert_ne!(
        a.current_incoming_keys().tag_key().as_bytes(),
        c.current_incoming_keys().tag_key().as_bytes()
    );
}

#[test]
fn handshake_period_zero_is_rejected() {
    let root = key(ROOT);
    assert!(matches!(
        derive_handshake_keys(&tid(), &root, 0, true),
        Err(Error::InvalidKeyPeriods)
    ));
}

#[test]
fn rotation_keys_reject_negative_period() {
    let root = key(ROOT);
    assert!(matches!(
        derive_rotation_keys(&tid(), &root, -1, true, true),
        Err(Error::InvalidTimePeriod)
    ));
}

#[test]
fn transport_keys_validate_period_relationships() {
    let t = tid();
    let make_in = |period| IncomingKeys::new(key(ROOT), key(ROOT), period);
    let out = OutgoingKeys::new(key(ROOT), key(ROOT), 1, true);
    assert!(TransportKeys::rotation(t.clone(), make_in(0), make_in(1), make_in(2), out,).is_ok());

    let t = tid();
    let out = OutgoingKeys::new(key(ROOT), key(ROOT), 1, true);
    assert!(matches!(
        TransportKeys::rotation(t.clone(), make_in(0), make_in(0), make_in(2), out),
        Err(Error::InvalidKeyPeriods)
    ));
    let out = OutgoingKeys::new(key(ROOT), key(ROOT), 1, true);
    assert!(matches!(
        TransportKeys::rotation(t, make_in(0), make_in(1), make_in(3), out),
        Err(Error::InvalidKeyPeriods)
    ));
}

#[test]
fn tag_encoding_matches_java_vector() {
    let tag = encode_tag(&key(ROOT), 4, 1_234_567_890).unwrap();
    assert_eq!(tag.as_slice(), hex("49d29a368f809e608755810d3d49b844"));
    assert_eq!(tag.len(), TAG_LENGTH);
}

#[test]
fn tag_encoding_is_sensitive_to_key_version_and_stream() {
    let tag = encode_tag(&key(ROOT), 4, 1234).unwrap();
    assert_ne!(tag, encode_tag(&key(ROOT), 5, 1234).unwrap());
    assert_ne!(tag, encode_tag(&key(ROOT), 4, 1235).unwrap());
    assert_ne!(
        tag,
        encode_tag(
            &key("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"),
            4,
            1234
        )
        .unwrap()
    );
    assert!(matches!(
        encode_tag(&key(ROOT), 4, u32::MAX as u64 + 1),
        Err(Error::InvalidStreamNumber)
    ));
}

#[test]
fn static_master_key_is_symmetric() {
    let ours = AgreementKeyPair::from_secret(&[1; 32]);
    let theirs = AgreementKeyPair::from_secret(&[2; 32]);
    let a = derive_static_master_key(theirs.public_key(), &ours).unwrap();
    let b = derive_static_master_key(ours.public_key(), &theirs).unwrap();
    assert_eq!(a.as_bytes(), b.as_bytes());
}

#[test]
fn handshake_update_shifts_by_one_and_two_periods() {
    let root = key(ROOT);
    let k = derive_handshake_keys(&tid(), &root, 123, true).unwrap();
    let curr = *k.current_incoming_keys().tag_key().as_bytes();
    let next = *k.next_incoming_keys().tag_key().as_bytes();
    let k124 = update_transport_keys(k, 124).unwrap();
    assert_eq!(k124.previous_incoming_keys().tag_key().as_bytes(), &curr);
    assert_eq!(k124.current_incoming_keys().tag_key().as_bytes(), &next);
    assert_eq!(k124.time_period(), 124);

    let k = derive_handshake_keys(&tid(), &key(ROOT), 123, true).unwrap();
    let next = *k.next_incoming_keys().tag_key().as_bytes();
    let k125 = update_transport_keys(k, 125).unwrap();
    assert_eq!(k125.previous_incoming_keys().tag_key().as_bytes(), &next);
    assert_eq!(k125.time_period(), 125);
}

#[test]
fn handshake_update_by_three_periods_replaces_keys() {
    let root = key(ROOT);
    let k = derive_handshake_keys(&tid(), &root, 123, true).unwrap();
    let current = *k.current_incoming_keys().tag_key().as_bytes();
    let k126 = update_transport_keys(k, 126).unwrap();
    assert_eq!(k126.time_period(), 126);
    assert_ne!(k126.current_incoming_keys().tag_key().as_bytes(), &current);
    assert_eq!(k126.is_alice(), Some(true));
}

#[test]
fn handshake_root_and_transport_id_affect_keys() {
    let root = key(ROOT);
    let other_root = key("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");
    let a = derive_handshake_keys(&tid(), &root, 123, true).unwrap();
    let b = derive_handshake_keys(&TransportId::new("other").unwrap(), &root, 123, true).unwrap();
    let c = derive_handshake_keys(&tid(), &other_root, 123, true).unwrap();
    assert_ne!(
        a.current_incoming_keys().tag_key().as_bytes(),
        b.current_incoming_keys().tag_key().as_bytes()
    );
    assert_ne!(
        a.current_incoming_keys().tag_key().as_bytes(),
        c.current_incoming_keys().tag_key().as_bytes()
    );
}

#[test]
fn rotation_and_handshake_key_sets_are_distinct() {
    let root = key(ROOT);
    let rotation = derive_rotation_keys(&tid(), &root, 123, true, true).unwrap();
    let handshake = derive_handshake_keys(&tid(), &key(ROOT), 123, true).unwrap();
    assert_ne!(
        rotation.current_incoming_keys().tag_key().as_bytes(),
        handshake.current_incoming_keys().tag_key().as_bytes()
    );
    assert_ne!(
        rotation.current_outgoing_keys().tag_key().as_bytes(),
        handshake.current_outgoing_keys().tag_key().as_bytes()
    );
}

#[test]
fn supports_first_valid_periods() {
    let root = key(ROOT);
    let rotation = derive_rotation_keys(&tid(), &root, 0, true, true).unwrap();
    assert_eq!(rotation.time_period(), 0);
    assert_eq!(rotation.previous_incoming_keys().time_period(), -1);

    let handshake = derive_handshake_keys(&tid(), &key(ROOT), 1, true).unwrap();
    assert_eq!(handshake.time_period(), 1);
    assert_eq!(handshake.previous_incoming_keys().time_period(), 0);
}
