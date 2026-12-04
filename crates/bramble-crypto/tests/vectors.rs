use bramble_crypto::{
    agreement::AgreementKeyPair,
    armour::{ascii_armour_unwrap, ascii_armour_wrap},
    decrypt_with_password, derive_key, derive_shared_secret, derive_shared_secret_2dh,
    encode_onion, encrypt_with_password, generate_secret_key, generate_unique_id, hash,
    is_encrypted_with_strengthened_key, mac, mac_raw, secretbox_decrypt, secretbox_encrypt, sign,
    verify_mac, verify_signature, DecryptionError, Error, KeyStrengthener, SecretKey,
    SignatureKeyPair, StrengthenerError, DEFAULT_SCRYPT_COST,
};

#[allow(deprecated)]
use bramble_crypto::derive_shared_secret_badly;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn array32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

const LABEL: &str = "test";
const INPUT_0: &str = "";
const INPUT_1: &str = "616263";
const INPUT_2: &str = "00ff";

#[test]
fn hash_matches_java_framing() {
    let inputs = [&hex(INPUT_0)[..], &hex(INPUT_1)[..], &hex(INPUT_2)[..]];
    assert_eq!(
        hash(LABEL, &inputs).unwrap().as_slice(),
        hex("a2266235dbb36d045e6a04e94421ebdc4d2c6d2ae9b31d3dea265ac7853ac3cd")
    );
}

#[test]
fn mac_and_derive_key_match_java_framing() {
    let key = SecretKey::from_slice(&(0u8..32).collect::<Vec<_>>()).unwrap();
    let inputs = [&hex(INPUT_0)[..], &hex(INPUT_1)[..], &hex(INPUT_2)[..]];
    let expected = hex("6cf1c8bae8c84f569cf20f864ac2a731dadd2dc7da054b09593eb8dc5cb95ea6");
    assert_eq!(mac(LABEL, &key, &inputs).unwrap().as_slice(), expected);
    assert_eq!(
        derive_key(LABEL, &key, &inputs)
            .unwrap()
            .as_bytes()
            .as_slice(),
        expected
    );
    assert!(verify_mac(&expected, LABEL, &key, &inputs).unwrap());
}

#[test]
fn hash_and_mac_are_unambiguous_and_domain_separated() {
    let key = SecretKey::from_slice(&[7; 32]).unwrap();
    let ab_c = [&b"ab"[..], &b"c"[..]];
    let a_bc = [&b"a"[..], &b"bc"[..]];
    assert_ne!(hash("x", &ab_c).unwrap(), hash("x", &a_bc).unwrap());
    assert_ne!(
        mac("x", &key, &ab_c).unwrap(),
        mac("x", &key, &a_bc).unwrap()
    );
    assert_ne!(hash("x", &ab_c).unwrap(), hash("y", &ab_c).unwrap());
    assert_ne!(
        mac("x", &key, &ab_c).unwrap(),
        mac("x", &SecretKey::from_slice(&[8; 32]).unwrap(), &ab_c).unwrap()
    );
}

#[test]
fn verify_mac_rejects_wrong_mac_length_and_value() {
    let key = SecretKey::from_slice(&[1; 32]).unwrap();
    let inputs = [&b"message"[..]];
    let mac = mac("label", &key, &inputs).unwrap();
    assert!(verify_mac(&mac, "label", &key, &inputs).unwrap());
    assert!(!verify_mac(&mac[..31], "label", &key, &inputs).unwrap());
    let mut wrong = mac;
    wrong[0] ^= 1;
    assert!(!verify_mac(&wrong, "label", &key, &inputs).unwrap());
    assert!(!verify_mac(&mac, "other", &key, &inputs).unwrap());
}

#[test]
fn ed25519_rfc8032_vector_and_public_key() {
    let seed = array32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let keypair = SignatureKeyPair::from_seed(&seed);
    assert_eq!(&keypair.to_seed_bytes(), &seed);
    assert_eq!(
        keypair.public_key().as_bytes().as_slice(),
        hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
    let signature = keypair.sign_raw(b"");
    assert_eq!(
        signature.as_bytes().as_slice(),
        hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    );
    assert!(keypair.public_key().verify_raw(b"", &signature));
    assert!(!keypair.public_key().verify_raw(b"x", &signature));
}

#[test]
fn labelled_signature_matches_java_framing() {
    let seed = array32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let keypair = SignatureKeyPair::from_seed(&seed);
    let signature = sign("test", b"hello briar", &keypair).unwrap();
    assert_eq!(
        signature.as_bytes().as_slice(),
        hex(
            "357629cea39a9a0f275d38fb8a82fd8f332f581117d5381c080e9c1a12baac82\
             b8843cff54dc55b619b724a26e2abe540584391640a5b348c6f67b2f5a30c900"
        )
    );
    assert!(verify_signature(&signature, "test", b"hello briar", keypair.public_key()).unwrap());
    assert!(!verify_signature(&signature, "test2", b"hello briar", keypair.public_key()).unwrap());
    assert!(!verify_signature(&signature, "test", b"hello briaR", keypair.public_key()).unwrap());
    let other = SignatureKeyPair::from_seed(&[9; 32]);
    assert!(!verify_signature(&signature, "test", b"hello briar", other.public_key()).unwrap());
}

#[test]
fn signature_labels_and_messages_are_length_prefixed() {
    let keypair = SignatureKeyPair::from_seed(&[3; 32]);
    // "ab" + "c" must not collide with "a" + "bc" when framed independently.
    let first = sign("ab", b"c", &keypair).unwrap();
    let second = sign("a", b"bc", &keypair).unwrap();
    assert_ne!(first, second);
    assert!(verify_signature(&first, "ab", b"c", keypair.public_key()).unwrap());
    assert!(!verify_signature(&first, "a", b"bc", keypair.public_key()).unwrap());
}

#[test]
fn x25519_rfc7748_vector_and_derived_secret() {
    let alice = AgreementKeyPair::from_secret(&array32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = AgreementKeyPair::from_secret(&array32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    assert_eq!(
        alice.public_key().as_bytes().as_slice(),
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public_key().as_bytes().as_slice(),
        hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let raw = alice.diffie_hellman(bob.public_key()).unwrap();
    assert_eq!(
        raw.as_bytes().as_slice(),
        hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    );
    let derived = derive_shared_secret("test", bob.public_key(), &alice, &[b"ctx"]).unwrap();
    assert_eq!(
        derived.as_bytes().as_slice(),
        hex("6a66cadd2e4aaec934fc77118c9eb42663fbfe63dcb05e0b1bde625a01f2bc50")
    );
    let reverse = derive_shared_secret("test", alice.public_key(), &bob, &[b"ctx"]).unwrap();
    assert_eq!(derived, reverse);
}

#[test]
fn x25519_rejects_all_zero_public_key() {
    let keypair = AgreementKeyPair::from_secret(&[5; 32]);
    let zero = bramble_crypto::AgreementPublicKey::from_bytes([0; 32]);
    assert!(matches!(
        keypair.diffie_hellman(&zero),
        Err(Error::WeakPublicKey)
    ));
}

#[test]
fn agreement_secret_key_is_clamped_like_java() {
    let keypair = AgreementKeyPair::from_secret(&[0xFF; 32]);
    let mut expected = [0xFF; 32];
    expected[0] &= 248;
    expected[31] &= 127;
    expected[31] |= 64;
    assert_eq!(keypair.secret_key_bytes(), expected);
}

#[test]
fn two_dh_shared_secret_is_symmetric() {
    let a_static = AgreementKeyPair::from_secret(&[1; 32]);
    let a_ephemeral = AgreementKeyPair::from_secret(&[2; 32]);
    let b_static = AgreementKeyPair::from_secret(&[3; 32]);
    let b_ephemeral = AgreementKeyPair::from_secret(&[4; 32]);
    let a = derive_shared_secret_2dh(
        "2dh",
        b_static.public_key(),
        b_ephemeral.public_key(),
        &a_static,
        &a_ephemeral,
        true,
        &[b"ctx"],
    )
    .unwrap();
    assert_eq!(
        a.as_bytes().as_slice(),
        hex("3cc79b6aa6ad86606fc172d47213d4b00e176f328d8830ae7b615f7000c439e6")
    );
    let b = derive_shared_secret_2dh(
        "2dh",
        a_static.public_key(),
        a_ephemeral.public_key(),
        &b_static,
        &b_ephemeral,
        false,
        &[b"ctx"],
    )
    .unwrap();
    assert_eq!(a, b);
}

#[test]
#[allow(deprecated)]
fn deprecated_two_dh_shared_secret_is_symmetric() {
    let a_static = AgreementKeyPair::from_secret(&[5; 32]);
    let a_ephemeral = AgreementKeyPair::from_secret(&[6; 32]);
    let b_static = AgreementKeyPair::from_secret(&[7; 32]);
    let b_ephemeral = AgreementKeyPair::from_secret(&[8; 32]);
    let a = derive_shared_secret_badly(
        "2dh",
        b_static.public_key(),
        b_ephemeral.public_key(),
        &a_static,
        &a_ephemeral,
        true,
        &[b"ctx"],
    )
    .unwrap();
    assert_eq!(
        a.as_bytes().as_slice(),
        hex("b6bb3a13f1a9fe0534bdf5cb0e82824d02d10691c9054a4e11029d44b4da586b")
    );
    let b = derive_shared_secret_badly(
        "2dh",
        a_static.public_key(),
        a_ephemeral.public_key(),
        &b_static,
        &b_ephemeral,
        false,
        &[b"ctx"],
    )
    .unwrap();
    assert_eq!(a, b);
}

#[test]
fn secretbox_matches_nacl_paper_vector() {
    let key = SecretKey::from_slice(&hex(
        "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389",
    ))
    .unwrap();
    let nonce: [u8; 24] = hex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")
        .try_into()
        .unwrap();
    let plaintext = hex(
        "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc\
         e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31\
         0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde\
         048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864\
         5e0705",
    );
    let expected = hex(
        "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce\
         48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972\
         71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae\
         90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3\
         7973f622a43d14a6599b1f654cb45a74e355a5",
    );
    assert_eq!(secretbox_encrypt(&key, &nonce, &plaintext), expected);
    assert_eq!(
        secretbox_decrypt(&key, &nonce, &expected).unwrap(),
        plaintext
    );
}

#[test]
fn secretbox_rejects_short_and_tampered_ciphertext() {
    let key = SecretKey::from_slice(&[1; 32]).unwrap();
    let nonce = [2u8; 24];
    let ciphertext = secretbox_encrypt(&key, &nonce, b"hello");
    assert_eq!(
        secretbox_decrypt(&key, &nonce, &ciphertext[..15]).unwrap_err(),
        DecryptionError::InvalidCiphertext
    );
    let mut tampered = ciphertext;
    tampered[0] ^= 1;
    assert_eq!(
        secretbox_decrypt(&key, &nonce, &tampered).unwrap_err(),
        DecryptionError::InvalidCiphertext
    );
    let mut tampered = secretbox_encrypt(&key, &nonce, b"hello");
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(secretbox_decrypt(&key, &nonce, &tampered).is_err());
}

#[test]
fn password_golden_vector_decrypts() {
    let blob = hex(
        "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         00000100000102030405060708090a0b0c0d0e0f1011121314151617\
         e59474a06ad928618a63df8078f64886f235eaf1f53c05f16ef451fa0634c395\
         ca948a7f26ccab040727afde",
    );
    assert_eq!(
        decrypt_with_password(&blob, "password", None).unwrap(),
        b"secret database key material"
    );
    assert!(!is_encrypted_with_strengthened_key(&blob));
}

#[test]
fn password_encrypt_decrypt_round_trip_and_format() {
    let plaintext = b"some database key";
    let blob = encrypt_with_password(plaintext, "password", None).unwrap();
    assert_eq!(blob[0], 0);
    assert_eq!(blob.len(), 1 + 32 + 4 + 24 + plaintext.len() + 16);
    assert_eq!(
        decrypt_with_password(&blob, "password", None).unwrap(),
        plaintext
    );
    let second = encrypt_with_password(plaintext, "password", None).unwrap();
    assert_ne!(blob, second, "salt and IV must be random");
}

#[test]
fn password_decrypt_rejects_wrong_password_and_malformed_blobs() {
    let blob = encrypt_with_password(b"secret", "password", None).unwrap();
    assert_eq!(
        decrypt_with_password(&blob, "wrong", None).unwrap_err(),
        DecryptionError::InvalidPassword
    );
    assert_eq!(
        decrypt_with_password(&blob[..blob.len() - 1], "password", None).unwrap_err(),
        DecryptionError::InvalidPassword
    );
    assert_eq!(
        decrypt_with_password(b"short", "password", None).unwrap_err(),
        DecryptionError::InvalidCiphertext
    );

    let mut bad_version = blob.clone();
    bad_version[0] = 2;
    assert_eq!(
        decrypt_with_password(&bad_version, "password", None).unwrap_err(),
        DecryptionError::InvalidCiphertext
    );

    for cost in [0u32, 1, 3, 1 << 21, 0x8000_0000] {
        let mut bad_cost = blob.clone();
        bad_cost[33..37].copy_from_slice(&cost.to_be_bytes());
        assert_eq!(
            decrypt_with_password(&bad_cost, "password", None).unwrap_err(),
            DecryptionError::InvalidCiphertext,
            "cost {cost}"
        );
    }

    let mut bad_iv = blob.clone();
    bad_iv[37] ^= 1;
    assert_eq!(
        decrypt_with_password(&bad_iv, "password", None).unwrap_err(),
        DecryptionError::InvalidPassword
    );
}

#[test]
fn password_cost_in_blob_is_the_scrypt_n() {
    let blob = encrypt_with_password(b"x", "password", None).unwrap();
    assert_eq!(
        u32::from_be_bytes(blob[33..37].try_into().unwrap()),
        DEFAULT_SCRYPT_COST
    );
}

struct XorStrengthener {
    initialised: bool,
    fail: bool,
}

impl XorStrengthener {
    fn new(initialised: bool) -> Self {
        Self {
            initialised,
            fail: false,
        }
    }
    fn failing() -> Self {
        Self {
            initialised: true,
            fail: true,
        }
    }
}

impl KeyStrengthener for XorStrengthener {
    fn is_initialised(&self) -> bool {
        self.initialised
    }

    fn strengthen_key(&self, key: SecretKey) -> Result<SecretKey, StrengthenerError> {
        if self.fail {
            return Err(StrengthenerError);
        }
        let mut bytes = *key.as_bytes();
        for byte in &mut bytes {
            *byte ^= 0xA5;
        }
        Ok(SecretKey::new(bytes))
    }
}

#[test]
fn password_strengthened_round_trip_and_missing_strengthener() {
    let strengthener = XorStrengthener::new(true);
    let blob = encrypt_with_password(b"secret", "password", Some(&strengthener)).unwrap();
    assert_eq!(blob[0], 1);
    assert!(is_encrypted_with_strengthened_key(&blob));
    assert_eq!(
        decrypt_with_password(&blob, "password", Some(&strengthener)).unwrap(),
        b"secret"
    );
    assert_eq!(
        decrypt_with_password(&blob, "password", None).unwrap_err(),
        DecryptionError::KeyStrengthenerError
    );

    let uninitialised = XorStrengthener::new(false);
    assert_eq!(
        decrypt_with_password(&blob, "password", Some(&uninitialised)).unwrap_err(),
        DecryptionError::KeyStrengthenerError
    );
}

#[test]
fn password_strengthener_failure_is_reported() {
    let strengthener = XorStrengthener::failing();
    let error = encrypt_with_password(b"secret", "password", Some(&strengthener)).unwrap_err();
    assert!(matches!(error, Error::Strengthener));
}

#[test]
fn password_wrong_strengthener_fails_authentication() {
    struct Reverse;
    impl KeyStrengthener for Reverse {
        fn is_initialised(&self) -> bool {
            true
        }
        fn strengthen_key(&self, key: SecretKey) -> Result<SecretKey, StrengthenerError> {
            let mut bytes = *key.as_bytes();
            bytes.reverse();
            Ok(SecretKey::new(bytes))
        }
    }
    let blob =
        encrypt_with_password(b"secret", "password", Some(&XorStrengthener::new(true))).unwrap();
    assert_eq!(
        decrypt_with_password(&blob, "password", Some(&Reverse)).unwrap_err(),
        DecryptionError::InvalidPassword
    );
}

#[test]
fn password_supports_unicode_passwords() {
    let password = "pässwörd-😀";
    let blob = encrypt_with_password(b"secret", password, None).unwrap();
    assert_eq!(
        decrypt_with_password(&blob, password, None).unwrap(),
        b"secret"
    );
}

#[test]
fn ascii_armour_matches_java_wrapping() {
    let bytes: Vec<u8> = (0..8).collect();
    assert_eq!(
        ascii_armour_wrap(&bytes, 70).unwrap(),
        "0001020304050607\r\n"
    );
    assert_eq!(
        ascii_armour_wrap(&bytes, 7).unwrap(),
        "0001020\r\n3040506\r\n07\r\n"
    );
    assert_eq!(ascii_armour_wrap(b"", 70).unwrap(), "");
    assert_eq!(ascii_armour_unwrap("0001020304050607").unwrap(), bytes);
    assert_eq!(
        ascii_armour_unwrap("0001020\r\n3040506\r\n07").unwrap(),
        bytes
    );
    assert_eq!(
        ascii_armour_unwrap("0001??020\rzz\n30z40..506\r\n07;;").unwrap(),
        bytes
    );
    assert_eq!(ascii_armour_unwrap("0").unwrap_err(), Error::InvalidHex);
    assert_eq!(
        ascii_armour_wrap(&bytes, 0).unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn onion_encoding_matches_tor_v3() {
    let public_key: [u8; 32] = (0..32).collect::<Vec<_>>().try_into().unwrap();
    assert_eq!(
        encode_onion(&public_key),
        "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead"
    );
    assert_eq!(
        encode_onion(&[0u8; 32]),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaam2dqd"
    );
    for i in 0..100u8 {
        let mut key = [0u8; 32];
        for (j, byte) in key.iter_mut().enumerate() {
            *byte = i.wrapping_mul(31).wrapping_add(j as u8);
        }
        let onion = encode_onion(&key);
        assert_eq!(onion.len(), 56);
        assert!(onion
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
    }
}

#[test]
fn key_generation_has_expected_lengths_and_entropy() {
    let a = generate_secret_key().unwrap();
    let b = generate_secret_key().unwrap();
    assert_eq!(a.as_bytes().len(), 32);
    assert_ne!(a, b);

    let a = generate_unique_id().unwrap();
    let b = generate_unique_id().unwrap();
    assert_eq!(a.len(), 32);
    assert_ne!(a, b);

    let keypair = SignatureKeyPair::generate().unwrap();
    assert_eq!(keypair.public_key().as_bytes().len(), 32);

    let keypair = AgreementKeyPair::generate().unwrap();
    assert_eq!(keypair.public_key().as_bytes().len(), 32);
}

#[test]
fn secret_key_validates_length() {
    assert_eq!(
        SecretKey::from_slice(&[0; 31]).unwrap_err(),
        Error::InvalidLength
    );
    assert_eq!(
        SecretKey::from_slice(&[0; 33]).unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn signature_verification_rejects_tampering() {
    let keypair = SignatureKeyPair::from_seed(&[11; 32]);
    let signature = sign("label", b"message", &keypair).unwrap();
    let mut tampered = *signature.as_bytes();
    tampered[0] ^= 1;
    let tampered = bramble_crypto::Signature::from_bytes(tampered);
    assert!(!verify_signature(&tampered, "label", b"message", keypair.public_key()).unwrap());
    assert!(!verify_signature(&signature, "label", b"messagf", keypair.public_key()).unwrap());
}

#[test]
fn signature_framing_handles_multibyte_labels() {
    let keypair = SignatureKeyPair::from_seed(&[12; 32]);
    let signature = sign("标签😀", b"", &keypair).unwrap();
    assert!(verify_signature(&signature, "标签😀", b"", keypair.public_key()).unwrap());
    assert!(!verify_signature(&signature, "标签", b"", keypair.public_key()).unwrap());
}

#[test]
fn secretbox_round_trips_empty_plaintext() {
    let key = SecretKey::from_slice(&[3; 32]).unwrap();
    let nonce = [4u8; 24];
    let ciphertext = secretbox_encrypt(&key, &nonce, b"");
    assert_eq!(ciphertext.len(), 16);
    assert_eq!(
        secretbox_decrypt(&key, &nonce, &ciphertext).unwrap(),
        Vec::<u8>::new()
    );
}

#[test]
fn password_decrypt_rejects_tampered_salt_and_ciphertext() {
    let mut blob = encrypt_with_password(b"secret", "password", None).unwrap();
    blob[1] ^= 1;
    assert_eq!(
        decrypt_with_password(&blob, "password", None).unwrap_err(),
        DecryptionError::InvalidPassword
    );

    let mut blob = encrypt_with_password(b"secret", "password", None).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 1;
    assert_eq!(
        decrypt_with_password(&blob, "password", None).unwrap_err(),
        DecryptionError::InvalidPassword
    );
}

#[test]
fn strengthened_flag_is_false_for_empty_input() {
    assert!(!is_encrypted_with_strengthened_key(&[]));
}

#[test]
fn x25519_ignores_the_unused_high_bit_of_public_keys() {
    let alice = AgreementKeyPair::from_secret(&array32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = AgreementKeyPair::from_secret(&array32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let mut equivalent = *alice.public_key().as_bytes();
    equivalent[31] ^= 0x80;
    let equivalent = bramble_crypto::AgreementPublicKey::from_bytes(equivalent);
    assert_eq!(
        bob.diffie_hellman(alice.public_key()).unwrap(),
        bob.diffie_hellman(&equivalent).unwrap()
    );
}

#[test]
fn raw_mac_is_unframed_blake2b() {
    let key = SecretKey::from_slice(&(0u8..32).collect::<Vec<_>>()).unwrap();
    let expected: [u8; 32] =
        hex("db41d7cd7e386addeb5a56a49a1ba14ccffd51fdb41df097637ab77b52f1696c")
            .try_into()
            .unwrap();
    assert_eq!(mac_raw(&key, b"raw-mac-test"), expected);
    assert_ne!(mac_raw(&key, b"abc"), mac("", &key, &[b"abc"]).unwrap());
}
