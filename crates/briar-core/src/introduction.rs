//! Wire codec and cryptographic primitives for the three-party introduction
//! protocol.
//!
//! These functions are deliberately independent of the session state machine:
//! they encode/decode the Java Briar message bodies and derive the session,
//! master, MAC, authentication, and activation values. The state machine and
//! contact-group transport are layered on top.

use std::collections::BTreeMap;

use bramble_api::identity::{Author, AuthorId};
use bramble_bdf::Value;
use bramble_crypto::{
    derive_key, derive_shared_secret, mac, verify_mac, verify_signature, AgreementKeyPair,
    AgreementPublicKey, SecretKey, Signature, SignatureKeyPair,
};
use briar_api::BriarError;

pub(crate) const CLIENT_ID: &str = "org.briarproject.briar.introduction";
pub(crate) const MAJOR_VERSION: u32 = 0;
pub(crate) const LABEL_SESSION_ID: &str = "org.briarproject.briar.introduction/SESSION_ID";
pub(crate) const LABEL_MASTER_KEY: &str = "org.briarproject.briar.introduction/MASTER_KEY";
pub(crate) const LABEL_ALICE_MAC_KEY: &str = "org.briarproject.briar.introduction/ALICE_MAC_KEY";
pub(crate) const LABEL_BOB_MAC_KEY: &str = "org.briarproject.briar.introduction/BOB_MAC_KEY";
pub(crate) const LABEL_AUTH_MAC: &str = "org.briarproject.briar.introduction/AUTH_MAC";
pub(crate) const LABEL_AUTH_SIGN: &str = "org.briarproject.briar.introduction/AUTH_SIGN";
pub(crate) const LABEL_AUTH_NONCE: &str = "org.briarproject.briar.introduction/AUTH_NONCE";
pub(crate) const LABEL_ACTIVATE_MAC: &str = "org.briarproject.briar.introduction/ACTIVATE_MAC";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessageType {
    Request = 0,
    Accept = 1,
    Decline = 2,
    Auth = 3,
    Activate = 4,
    Abort = 5,
}

impl MessageType {
    pub(crate) fn from_value(value: i64) -> Result<Self, BriarError> {
        match value {
            0 => Ok(Self::Request),
            1 => Ok(Self::Accept),
            2 => Ok(Self::Decline),
            3 => Ok(Self::Auth),
            4 => Ok(Self::Activate),
            5 => Ok(Self::Abort),
            _ => Err(BriarError::InvalidArgument(
                "unknown introduction message type".into(),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestMessage {
    pub previous: Option<[u8; 32]>,
    pub author: Author,
    pub text: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AcceptInfo {
    pub ephemeral_public: AgreementPublicKey,
    pub accept_timestamp: u64,
    pub transport_properties: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct AcceptMessage {
    pub session_id: [u8; 32],
    pub previous: Option<[u8; 32]>,
    pub info: AcceptInfo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeclineMessage {
    pub session_id: [u8; 32],
    pub previous: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthMessage {
    pub session_id: [u8; 32],
    pub previous: [u8; 32],
    pub mac: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActivateMessage {
    pub session_id: [u8; 32],
    pub previous: [u8; 32],
    pub mac: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AbortMessage {
    pub session_id: [u8; 32],
    pub previous: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum IntroductionMessage {
    Request(RequestMessage),
    Accept(AcceptMessage),
    Decline(DeclineMessage),
    Auth(AuthMessage),
    Activate(ActivateMessage),
    Abort(AbortMessage),
}

impl IntroductionMessage {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, BriarError> {
        let value = match self {
            Self::Request(message) => Value::List(vec![
                Value::Int(MessageType::Request as i64),
                optional_id(message.previous),
                author_to_value(&message.author),
                message
                    .text
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            ]),
            Self::Accept(message) => Value::List(vec![
                Value::Int(MessageType::Accept as i64),
                Value::Raw(message.session_id.to_vec()),
                optional_id(message.previous),
                Value::Raw(message.info.ephemeral_public.as_bytes().to_vec()),
                Value::Int(
                    i64::try_from(message.info.accept_timestamp)
                        .map_err(|_| BriarError::InvalidArgument("accept timestamp".into()))?,
                ),
                Value::Dictionary(message.info.transport_properties.clone()),
            ]),
            Self::Decline(message) => Value::List(vec![
                Value::Int(MessageType::Decline as i64),
                Value::Raw(message.session_id.to_vec()),
                optional_id(message.previous),
            ]),
            Self::Auth(message) => Value::List(vec![
                Value::Int(MessageType::Auth as i64),
                Value::Raw(message.session_id.to_vec()),
                Value::Raw(message.previous.to_vec()),
                Value::Raw(message.mac.to_vec()),
                Value::Raw(message.signature.to_vec()),
            ]),
            Self::Activate(message) => Value::List(vec![
                Value::Int(MessageType::Activate as i64),
                Value::Raw(message.session_id.to_vec()),
                Value::Raw(message.previous.to_vec()),
                Value::Raw(message.mac.to_vec()),
            ]),
            Self::Abort(message) => Value::List(vec![
                Value::Int(MessageType::Abort as i64),
                Value::Raw(message.session_id.to_vec()),
                optional_id(message.previous),
            ]),
        };
        Ok(bramble_bdf::to_vec(&value))
    }

    pub(crate) fn decode(body: &[u8]) -> Result<Self, BriarError> {
        let value = bramble_bdf::decode_exact(body)
            .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
        let Value::List(items) = value else {
            return Err(BriarError::InvalidArgument(
                "introduction body is not a list".into(),
            ));
        };
        let Some(Value::Int(kind)) = items.first() else {
            return Err(BriarError::InvalidArgument(
                "introduction type is not an integer".into(),
            ));
        };
        match MessageType::from_value(*kind)? {
            MessageType::Request => {
                expect_len(&items, 4)?;
                let previous = decode_optional_id(&items[1])?;
                let author = author_from_value(&items[2])?;
                let text = match &items[3] {
                    Value::Null => None,
                    Value::String(text) => {
                        if text.is_empty() {
                            return Err(BriarError::InvalidArgument(
                                "introduction text is empty".into(),
                            ));
                        }
                        Some(text.clone())
                    }
                    _ => {
                        return Err(BriarError::InvalidArgument(
                            "introduction text is not a string".into(),
                        ))
                    }
                };
                Ok(Self::Request(RequestMessage {
                    previous,
                    author,
                    text,
                }))
            }
            MessageType::Accept => {
                expect_len(&items, 6)?;
                let session_id = decode_id(&items[1])?;
                let previous = decode_optional_id(&items[2])?;
                let ephemeral_public = AgreementPublicKey::from_bytes(decode_id(&items[3])?);
                let Value::Int(accept_timestamp) = items[4] else {
                    return Err(BriarError::InvalidArgument(
                        "accept timestamp is not an integer".into(),
                    ));
                };
                let Value::Dictionary(transport_properties) = &items[5] else {
                    return Err(BriarError::InvalidArgument(
                        "transport properties are not a dictionary".into(),
                    ));
                };
                if transport_properties.is_empty() {
                    return Err(BriarError::InvalidArgument(
                        "transport properties are empty".into(),
                    ));
                }
                Ok(Self::Accept(AcceptMessage {
                    session_id,
                    previous,
                    info: AcceptInfo {
                        ephemeral_public,
                        accept_timestamp: u64::try_from(accept_timestamp).map_err(|_| {
                            BriarError::InvalidArgument("negative accept timestamp".into())
                        })?,
                        transport_properties: transport_properties.clone(),
                    },
                }))
            }
            MessageType::Decline => {
                expect_len(&items, 3)?;
                Ok(Self::Decline(DeclineMessage {
                    session_id: decode_id(&items[1])?,
                    previous: decode_optional_id(&items[2])?,
                }))
            }
            MessageType::Auth => {
                expect_len(&items, 5)?;
                let mac: [u8; 32] = decode_id(&items[3])?;
                let signature: [u8; 64] = as_raw(&items[4])?
                    .try_into()
                    .map_err(|_| BriarError::InvalidArgument("auth signature".into()))?;
                Ok(Self::Auth(AuthMessage {
                    session_id: decode_id(&items[1])?,
                    previous: decode_id(&items[2])?,
                    mac,
                    signature,
                }))
            }
            MessageType::Activate => {
                expect_len(&items, 4)?;
                Ok(Self::Activate(ActivateMessage {
                    session_id: decode_id(&items[1])?,
                    previous: decode_id(&items[2])?,
                    mac: decode_id(&items[3])?,
                }))
            }
            MessageType::Abort => {
                expect_len(&items, 3)?;
                Ok(Self::Abort(AbortMessage {
                    session_id: decode_id(&items[1])?,
                    previous: decode_optional_id(&items[2])?,
                }))
            }
        }
    }
}

/// Derives the shared session ID from the introducer and the two introducees.
pub(crate) fn session_id(
    introducer: AuthorId,
    local: AuthorId,
    remote: AuthorId,
) -> Result<[u8; 32], BriarError> {
    let (alice, bob) = ordered(local, remote);
    bramble_crypto::hash(
        LABEL_SESSION_ID,
        &[introducer.as_bytes(), alice.as_bytes(), bob.as_bytes()],
    )
    .map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn is_alice(local: AuthorId, remote: AuthorId) -> bool {
    local.as_bytes() < remote.as_bytes()
}

/// Derives the introducee master key from the two ephemeral agreements.
pub(crate) fn derive_master_key(
    local_keypair: &AgreementKeyPair,
    local_public: &AgreementPublicKey,
    remote_public: &AgreementPublicKey,
    alice: bool,
) -> Result<SecretKey, BriarError> {
    let (first, second) = if alice {
        (local_public.as_bytes(), remote_public.as_bytes())
    } else {
        (remote_public.as_bytes(), local_public.as_bytes())
    };
    derive_shared_secret(
        LABEL_MASTER_KEY,
        remote_public,
        local_keypair,
        &[&[MAJOR_VERSION as u8], first, second],
    )
    .map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn derive_mac_key(master: &SecretKey, alice: bool) -> Result<SecretKey, BriarError> {
    derive_key(
        if alice {
            LABEL_ALICE_MAC_KEY
        } else {
            LABEL_BOB_MAC_KEY
        },
        master,
        &[],
    )
    .map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn auth_mac(
    mac_key: &SecretKey,
    introducer: AuthorId,
    local: AuthorId,
    local_info: &AcceptInfo,
    remote: AuthorId,
    remote_info: &AcceptInfo,
) -> Result<[u8; 32], BriarError> {
    let inputs = auth_mac_inputs(introducer, local, local_info, remote, remote_info)?;
    mac(LABEL_AUTH_MAC, mac_key, &[&inputs])
        .map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn verify_auth_mac(
    expected: &[u8; 32],
    mac_key: &SecretKey,
    introducer: AuthorId,
    local: AuthorId,
    local_info: &AcceptInfo,
    remote: AuthorId,
    remote_info: &AcceptInfo,
) -> Result<bool, BriarError> {
    let inputs = auth_mac_inputs(introducer, local, local_info, remote, remote_info)?;
    verify_mac(expected, LABEL_AUTH_MAC, mac_key, &[&inputs])
        .map_err(|error| BriarError::Internal(error.to_string()))
}

fn auth_mac_inputs(
    introducer: AuthorId,
    local: AuthorId,
    local_info: &AcceptInfo,
    remote: AuthorId,
    remote_info: &AcceptInfo,
) -> Result<Vec<u8>, BriarError> {
    let local_info = Value::List(vec![
        Value::Raw(local.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(local_info.accept_timestamp)
                .map_err(|_| BriarError::InvalidArgument("accept timestamp".into()))?,
        ),
        Value::Raw(local_info.ephemeral_public.as_bytes().to_vec()),
        Value::Dictionary(local_info.transport_properties.clone()),
    ]);
    let remote_info = Value::List(vec![
        Value::Raw(remote.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(remote_info.accept_timestamp)
                .map_err(|_| BriarError::InvalidArgument("accept timestamp".into()))?,
        ),
        Value::Raw(remote_info.ephemeral_public.as_bytes().to_vec()),
        Value::Dictionary(remote_info.transport_properties.clone()),
    ]);
    Ok(bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(introducer.as_bytes().to_vec()),
        local_info,
        remote_info,
    ])))
}

pub(crate) fn auth_nonce(mac_key: &SecretKey) -> Result<[u8; 32], BriarError> {
    mac(LABEL_AUTH_NONCE, mac_key, &[]).map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn sign_auth(
    mac_key: &SecretKey,
    keypair: &SignatureKeyPair,
) -> Result<[u8; 64], BriarError> {
    let nonce = auth_nonce(mac_key)?;
    bramble_crypto::sign(LABEL_AUTH_SIGN, &nonce, keypair)
        .map(|signature| *signature.as_bytes())
        .map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn verify_auth_signature(
    signature: &[u8; 64],
    mac_key: &SecretKey,
    public_key: &bramble_crypto::SignaturePublicKey,
) -> Result<bool, BriarError> {
    let nonce = auth_nonce(mac_key)?;
    verify_signature(
        &Signature::from_bytes(*signature),
        LABEL_AUTH_SIGN,
        &nonce,
        public_key,
    )
    .map_err(|error| BriarError::Internal(error.to_string()))
}

pub(crate) fn activate_mac(mac_key: &SecretKey) -> Result<[u8; 32], BriarError> {
    mac(LABEL_ACTIVATE_MAC, mac_key, &[]).map_err(|error| BriarError::Internal(error.to_string()))
}

fn ordered(first: AuthorId, second: AuthorId) -> (AuthorId, AuthorId) {
    if first.as_bytes() < second.as_bytes() {
        (first, second)
    } else {
        (second, first)
    }
}

fn optional_id(id: Option<[u8; 32]>) -> Value {
    id.map(|id| Value::Raw(id.to_vec())).unwrap_or(Value::Null)
}

fn author_to_value(author: &Author) -> Value {
    Value::List(vec![
        Value::Raw(author.id().as_bytes().to_vec()),
        Value::Int(i64::from(author.format_version())),
        Value::String(author.name().to_owned()),
        Value::Raw(author.public_key().as_bytes().to_vec()),
    ])
}

fn author_from_value(value: &Value) -> Result<Author, BriarError> {
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument("author is not a list".into()));
    };
    expect_len(items, 4)?;
    let id = decode_id(&items[0])?;
    let Value::Int(format_version) = items[1] else {
        return Err(BriarError::InvalidArgument("author version".into()));
    };
    let Value::String(name) = &items[2] else {
        return Err(BriarError::InvalidArgument("author name".into()));
    };
    let public_key = bramble_crypto::SignaturePublicKey::from_bytes(decode_id(&items[3])?);
    Author::new(
        AuthorId::from_bytes(id),
        u32::try_from(format_version)
            .map_err(|_| BriarError::InvalidArgument("author version".into()))?,
        name.clone(),
        public_key,
    )
    .map_err(|error| BriarError::InvalidArgument(error.to_string()))
}

fn expect_len(items: &[Value], expected: usize) -> Result<(), BriarError> {
    if items.len() != expected {
        return Err(BriarError::InvalidArgument(
            "unexpected introduction field count".into(),
        ));
    }
    Ok(())
}

fn decode_id(value: &Value) -> Result<[u8; 32], BriarError> {
    as_raw(value)?
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("expected 32-byte id".into()))
}

fn decode_optional_id(value: &Value) -> Result<Option<[u8; 32]>, BriarError> {
    match value {
        Value::Null => Ok(None),
        value => decode_id(value).map(Some),
    }
}

fn as_raw(value: &Value) -> Result<&[u8], BriarError> {
    match value {
        Value::Raw(raw) => Ok(raw),
        _ => Err(BriarError::InvalidArgument("expected raw bytes".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn author(name: &str) -> (Author, SignatureKeyPair) {
        let keypair = SignatureKeyPair::generate().unwrap();
        let author = Author::new(
            AuthorId::from_bytes([name.len() as u8; 32]),
            1,
            name.to_owned(),
            *keypair.public_key(),
        )
        .unwrap();
        (author, keypair)
    }

    fn accept_info(keypair: &AgreementKeyPair, timestamp: u64) -> AcceptInfo {
        let mut properties = BTreeMap::new();
        properties.insert("tcp".to_owned(), Value::Dictionary(BTreeMap::new()));
        AcceptInfo {
            ephemeral_public: *keypair.public_key(),
            accept_timestamp: timestamp,
            transport_properties: properties,
        }
    }

    #[test]
    fn message_bodies_round_trip() {
        let (author, _) = author("alice");
        let session_id = [0x11; 32];
        let previous = [0x22; 32];
        let keypair = AgreementKeyPair::generate().unwrap();
        let messages = vec![
            IntroductionMessage::Request(RequestMessage {
                previous: Some(previous),
                author,
                text: Some("meet".into()),
            }),
            IntroductionMessage::Accept(AcceptMessage {
                session_id,
                previous: Some(previous),
                info: accept_info(&keypair, 42),
            }),
            IntroductionMessage::Decline(DeclineMessage {
                session_id,
                previous: None,
            }),
            IntroductionMessage::Auth(AuthMessage {
                session_id,
                previous,
                mac: [0x33; 32],
                signature: [0x44; 64],
            }),
            IntroductionMessage::Activate(ActivateMessage {
                session_id,
                previous,
                mac: [0x55; 32],
            }),
            IntroductionMessage::Abort(AbortMessage {
                session_id,
                previous: Some(previous),
            }),
        ];
        for message in messages {
            let encoded = message.encode().unwrap();
            assert_eq!(IntroductionMessage::decode(&encoded).unwrap(), message);
        }
    }

    #[test]
    fn session_ids_and_master_keys_agree() {
        let introducer = AuthorId::from_bytes([1; 32]);
        let alice = AuthorId::from_bytes([2; 32]);
        let bob = AuthorId::from_bytes([3; 32]);
        assert_eq!(
            session_id(introducer, alice, bob).unwrap(),
            session_id(introducer, bob, alice).unwrap()
        );

        let alice_keypair = AgreementKeyPair::generate().unwrap();
        let bob_keypair = AgreementKeyPair::generate().unwrap();
        let alice_public = *alice_keypair.public_key();
        let bob_public = *bob_keypair.public_key();
        let alice_master = derive_master_key(
            &alice_keypair,
            &alice_public,
            &bob_public,
            is_alice(alice, bob),
        )
        .unwrap();
        let bob_master = derive_master_key(
            &bob_keypair,
            &bob_public,
            &alice_public,
            is_alice(bob, alice),
        )
        .unwrap();
        assert_eq!(alice_master.as_bytes(), bob_master.as_bytes());

        let alice_mac = derive_mac_key(&alice_master, true).unwrap();
        let bob_mac = derive_mac_key(&alice_master, false).unwrap();
        assert_ne!(alice_mac.as_bytes(), bob_mac.as_bytes());

        let alice_info = accept_info(&alice_keypair, 10);
        let bob_info = accept_info(&bob_keypair, 11);
        let mac = auth_mac(&alice_mac, introducer, alice, &alice_info, bob, &bob_info).unwrap();
        assert!(verify_auth_mac(
            &mac,
            &alice_mac,
            introducer,
            alice,
            &alice_info,
            bob,
            &bob_info
        )
        .unwrap());
        assert!(!verify_auth_mac(
            &mac,
            &alice_mac,
            introducer,
            alice,
            &alice_info,
            bob,
            &accept_info(&bob_keypair, 12)
        )
        .unwrap());

        let (_, signing_keypair) = author("alice");
        let signature = sign_auth(&alice_mac, &signing_keypair).unwrap();
        assert!(
            verify_auth_signature(&signature, &alice_mac, signing_keypair.public_key()).unwrap()
        );
        let activate = activate_mac(&bob_mac).unwrap();
        assert_eq!(activate, activate_mac(&bob_mac).unwrap());
    }
}
