use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bramble_bdf::{Error as BdfError, Value};

const STORE_MAGIC: &[u8] = b"BRIASTORE1";
const STORE_VERSION: i64 = 1;

#[derive(Debug)]
pub(crate) enum StorageError {
    Io(io::Error),
    Format(String),
    Crypto(String),
    Database(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Format(message) => write!(f, "storage format error: {message}"),
            Self::Crypto(message) => write!(f, "storage crypto error: {message}"),
            Self::Database(message) => write!(f, "storage database error: {message}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<BdfError> for StorageError {
    fn from(error: BdfError) -> Self {
        Self::Format(error.to_string())
    }
}

impl From<bramble_crypto::Error> for StorageError {
    fn from(error: bramble_crypto::Error) -> Self {
        Self::Crypto(error.to_string())
    }
}

impl From<bramble_crypto::DecryptionError> for StorageError {
    fn from(error: bramble_crypto::DecryptionError) -> Self {
        Self::Crypto(error.to_string())
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedAuthor {
    pub id: [u8; 32],
    pub format_version: u32,
    pub name: String,
    pub public_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedIdentity {
    pub author: PersistedAuthor,
    pub signature_seed: [u8; 32],
    pub handshake_secret: [u8; 32],
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedMessage {
    pub id: [u8; 32],
    pub group_id: [u8; 32],
    pub contact_id: u32,
    pub timestamp: u64,
    pub local: bool,
    pub read: bool,
    pub text: String,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedAttachment {
    pub id: [u8; 32],
    pub group_id: [u8; 32],
    pub contact_id: u32,
    pub timestamp: u64,
    pub content_type: String,
    pub descriptor_length: u32,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedContact {
    pub contact_id: u32,
    pub author: PersistedAuthor,
    pub local_author_id: [u8; 32],
    pub alias: Option<String>,
    pub verified: bool,
    pub added_at: u64,
    pub auto_delete_ms: Option<u64>,
    pub group_id: [u8; 32],
    pub messages: Vec<PersistedMessage>,
    pub attachments: Vec<PersistedAttachment>,
    pub sharing_raw: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedFeedEntry {
    pub id: String,
    pub feed_id: u64,
    pub title: String,
    pub link: Option<String>,
    pub summary: String,
    pub published: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedFeed {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub blog_id: [u8; 32],
    pub author: PersistedAuthor,
    pub seed: [u8; 32],
    pub entries: Vec<PersistedFeedEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedPrivateGroupMessage {
    pub id: [u8; 32],
    pub group_id: [u8; 32],
    pub timestamp: u64,
    pub text: String,
    pub parent: Option<[u8; 32]>,
    pub local: bool,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedSharingInvitation {
    pub id: [u8; 32],
    pub contact_id: u32,
    pub target_kind: u8,
    pub group_id: [u8; 32],
    pub name: String,
    pub salt: Vec<u8>,
    pub creator: PersistedAuthor,
    pub inviter: [u8; 32],
    pub timestamp: u64,
    pub status: u8,
    pub creator_signature: Option<Vec<u8>>,
    pub invite_timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedSharingState {
    pub target_kind: u8,
    pub group_id: [u8; 32],
    pub contact_id: u32,
    pub state: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedShare {
    pub target_kind: u8,
    pub group_id: [u8; 32],
    pub contact_id: u32,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedIntroduction {
    pub id: u64,
    pub introducer: [u8; 32],
    pub first: [u8; 32],
    pub second: [u8; 32],
    pub message: String,
    pub status: u8,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PersistedAcceptInfo {
    pub ephemeral_public: [u8; 32],
    pub accept_timestamp: u64,
    pub transport_properties: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PersistedIntroductionSession {
    pub session_id: [u8; 32],
    pub introduction_id: u64,
    pub role: u8,
    pub state: u8,
    pub introducer: [u8; 32],
    pub local: [u8; 32],
    pub remote: [u8; 32],
    pub remote_author: PersistedAuthor,
    pub contact_id: u32,
    pub group_id: [u8; 32],
    pub local_accept: Option<PersistedAcceptInfo>,
    pub remote_accept: Option<PersistedAcceptInfo>,
    pub ephemeral_secret: Option<[u8; 32]>,
    pub master_key: Option<[u8; 32]>,
    pub mac_key: Option<[u8; 32]>,
    pub local_messages: Vec<Vec<u8>>,
    pub remote_messages: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedPrivateGroup {
    pub id: [u8; 32],
    pub name: String,
    pub salt: Vec<u8>,
    pub creator: PersistedAuthor,
    pub members: Vec<[u8; 32]>,
    pub messages: Vec<PersistedPrivateGroupMessage>,
    pub joins: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedAvatar {
    pub author_id: [u8; 32],
    pub content_type: String,
    pub data: Vec<u8>,
    pub version: u64,
    pub raw: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedBlogPost {
    pub id: [u8; 32],
    pub blog_id: [u8; 32],
    pub timestamp: u64,
    pub text: String,
    pub local: bool,
    pub read: bool,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedBlog {
    pub id: [u8; 32],
    pub author: PersistedAuthor,
    pub rss_feed: bool,
    pub posts: Vec<PersistedBlogPost>,
    pub comments: Vec<PersistedBlogComment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedBlogComment {
    pub id: [u8; 32],
    pub blog_id: [u8; 32],
    pub parent_id: [u8; 32],
    pub timestamp: u64,
    pub text: Option<String>,
    pub local: bool,
    pub read: bool,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedForumPost {
    pub id: [u8; 32],
    pub forum_id: [u8; 32],
    pub timestamp: u64,
    pub text: String,
    pub parent: Option<[u8; 32]>,
    pub local: bool,
    pub read: bool,
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedForum {
    pub id: [u8; 32],
    pub name: String,
    pub salt: Vec<u8>,
    pub posts: Vec<PersistedForumPost>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PersistedState {
    pub identity: PersistedIdentity,
    pub contacts: Vec<PersistedContact>,
    pub blogs: Vec<PersistedBlog>,
    pub forums: Vec<PersistedForum>,
    pub avatars: Vec<PersistedAvatar>,
    pub feeds: Vec<PersistedFeed>,
    pub private_groups: Vec<PersistedPrivateGroup>,
    pub introductions: Vec<PersistedIntroduction>,
    pub introduction_sessions: Vec<PersistedIntroductionSession>,
    pub shares: Vec<PersistedShare>,
    pub sharing_invitations: Vec<PersistedSharingInvitation>,
    pub sharing_states: Vec<PersistedSharingState>,
    pub next_feed_id: u64,
    pub next_introduction_id: u64,
    pub next_contact_id: u32,
}

pub(crate) trait BriarStore: Send + Sync {
    fn load(&self) -> Result<Option<PersistedState>, StorageError>;
    fn save(&self, state: &PersistedState) -> Result<(), StorageError>;
}

#[derive(Default)]
pub(crate) struct InMemoryStore {
    state: Mutex<Option<PersistedState>>,
}

impl BriarStore for InMemoryStore {
    fn load(&self) -> Result<Option<PersistedState>, StorageError> {
        Ok(self.state.lock().expect("store lock poisoned").clone())
    }

    fn save(&self, state: &PersistedState) -> Result<(), StorageError> {
        *self.state.lock().expect("store lock poisoned") = Some(state.clone());
        Ok(())
    }
}

/// Encrypted file store using BDF for serialization and scrypt +
/// XSalsa20-Poly1305 for at-rest encryption.
pub(crate) struct EncryptedFileStore {
    path: PathBuf,
    password: String,
}

impl EncryptedFileStore {
    pub fn new(path: impl Into<PathBuf>, password: &str) -> Self {
        Self {
            path: path.into(),
            password: password.to_owned(),
        }
    }
}

impl BriarStore for EncryptedFileStore {
    fn load(&self) -> Result<Option<PersistedState>, StorageError> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StorageError::Io(error)),
        };
        if bytes.len() < STORE_MAGIC.len() || &bytes[..STORE_MAGIC.len()] != STORE_MAGIC {
            return Err(StorageError::Format("invalid store header".into()));
        }
        let plaintext = bramble_crypto::decrypt_with_password(
            &bytes[STORE_MAGIC.len()..],
            &self.password,
            None,
        )?;
        PersistedState::from_bytes(&plaintext).map(Some)
    }

    fn save(&self, state: &PersistedState) -> Result<(), StorageError> {
        let plaintext = state.to_bytes()?;
        let ciphertext = bramble_crypto::encrypt_with_password(&plaintext, &self.password, None)?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp_path = self.path.with_extension("tmp");
        let mut bytes = Vec::with_capacity(STORE_MAGIC.len() + ciphertext.len());
        bytes.extend_from_slice(STORE_MAGIC);
        bytes.extend_from_slice(&ciphertext);
        fs::write(&temp_path, bytes)?;
        fs::rename(temp_path, &self.path)?;
        Ok(())
    }
}

impl PersistedState {
    fn to_bytes(&self) -> Result<Vec<u8>, StorageError> {
        Ok(bramble_bdf::to_vec(&self.to_value()?))
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, StorageError> {
        let value = bramble_bdf::decode_exact(bytes)?;
        Self::from_value(&value)
    }

    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("version", Value::Int(STORE_VERSION)),
            ("identity", self.identity.to_value()?),
            (
                "contacts",
                Value::List(
                    self.contacts
                        .iter()
                        .map(PersistedContact::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "blogs",
                Value::List(
                    self.blogs
                        .iter()
                        .map(PersistedBlog::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "forums",
                Value::List(
                    self.forums
                        .iter()
                        .map(PersistedForum::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "avatars",
                Value::List(
                    self.avatars
                        .iter()
                        .map(PersistedAvatar::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "feeds",
                Value::List(
                    self.feeds
                        .iter()
                        .map(PersistedFeed::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "private_groups",
                Value::List(
                    self.private_groups
                        .iter()
                        .map(PersistedPrivateGroup::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "introductions",
                Value::List(
                    self.introductions
                        .iter()
                        .map(PersistedIntroduction::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "introduction_sessions",
                Value::List(
                    self.introduction_sessions
                        .iter()
                        .map(PersistedIntroductionSession::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "shares",
                Value::List(
                    self.shares
                        .iter()
                        .map(PersistedShare::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "sharing_invitations",
                Value::List(
                    self.sharing_invitations
                        .iter()
                        .map(PersistedSharingInvitation::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "sharing_states",
                Value::List(
                    self.sharing_states
                        .iter()
                        .map(PersistedSharingState::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            ("next_feed_id", int_u64(self.next_feed_id)?),
            ("next_introduction_id", int_u64(self.next_introduction_id)?),
            ("next_contact_id", int_u32(self.next_contact_id)?),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        let version = as_i64(required(dict, "version")?)?;
        if version != STORE_VERSION {
            return Err(StorageError::Format(format!(
                "unsupported store version {version}"
            )));
        }
        let identity = PersistedIdentity::from_value(required(dict, "identity")?)?;
        let contacts = as_list(required(dict, "contacts")?)?
            .iter()
            .map(PersistedContact::from_value)
            .collect::<Result<_, _>>()?;
        let blogs = match dict.get("blogs") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedBlog::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let forums = match dict.get("forums") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedForum::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let avatars = match dict.get("avatars") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedAvatar::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let feeds = match dict.get("feeds") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedFeed::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let private_groups = match dict.get("private_groups") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedPrivateGroup::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let introductions = match dict.get("introductions") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedIntroduction::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let introduction_sessions = match dict.get("introduction_sessions") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedIntroductionSession::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let shares = match dict.get("shares") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedShare::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let sharing_invitations = match dict.get("sharing_invitations") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedSharingInvitation::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let sharing_states = match dict.get("sharing_states") {
            Some(value) => as_list(value)?
                .iter()
                .map(PersistedSharingState::from_value)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let next_feed_id = match dict.get("next_feed_id") {
            Some(value) => as_u64(value)?,
            None => 1,
        };
        let next_introduction_id = match dict.get("next_introduction_id") {
            Some(value) => as_u64(value)?,
            None => 1,
        };
        let next_contact_id = as_u32(required(dict, "next_contact_id")?)?;
        Ok(Self {
            identity,
            contacts,
            blogs,
            forums,
            avatars,
            feeds,
            private_groups,
            introductions,
            introduction_sessions,
            shares,
            sharing_invitations,
            sharing_states,
            next_feed_id,
            next_introduction_id,
            next_contact_id,
        })
    }
}

impl PersistedIdentity {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("author", self.author.to_value()?),
            ("signature_seed", Value::Raw(self.signature_seed.to_vec())),
            (
                "handshake_secret",
                Value::Raw(self.handshake_secret.to_vec()),
            ),
            ("created_at", int_u64(self.created_at)?),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            author: PersistedAuthor::from_value(required(dict, "author")?)?,
            signature_seed: as_id(required(dict, "signature_seed")?)?,
            handshake_secret: as_id(required(dict, "handshake_secret")?)?,
            created_at: as_u64(required(dict, "created_at")?)?,
        })
    }
}

impl PersistedAuthor {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("format_version", int_u32(self.format_version)?),
            ("name", Value::String(self.name.clone())),
            ("public_key", Value::Raw(self.public_key.to_vec())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            format_version: as_u32(required(dict, "format_version")?)?,
            name: as_string(required(dict, "name")?)?.to_owned(),
            public_key: as_id(required(dict, "public_key")?)?,
        })
    }
}

impl PersistedContact {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("contact_id", int_u32(self.contact_id)?),
            ("author", self.author.to_value()?),
            ("local_author_id", Value::Raw(self.local_author_id.to_vec())),
            (
                "alias",
                match &self.alias {
                    Some(alias) => Value::String(alias.clone()),
                    None => Value::Null,
                },
            ),
            ("verified", Value::Bool(self.verified)),
            ("added_at", int_u64(self.added_at)?),
            (
                "auto_delete_ms",
                match self.auto_delete_ms {
                    Some(ttl) => int_u64(ttl)?,
                    None => Value::Null,
                },
            ),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            (
                "messages",
                Value::List(
                    self.messages
                        .iter()
                        .map(PersistedMessage::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "attachments",
                Value::List(
                    self.attachments
                        .iter()
                        .map(PersistedAttachment::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "sharing_raw",
                Value::List(
                    self.sharing_raw
                        .iter()
                        .map(|raw| Value::Raw(raw.clone()))
                        .collect(),
                ),
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            contact_id: as_u32(required(dict, "contact_id")?)?,
            author: PersistedAuthor::from_value(required(dict, "author")?)?,
            local_author_id: as_id(required(dict, "local_author_id")?)?,
            alias: match required(dict, "alias")? {
                Value::Null => None,
                Value::String(alias) => Some(alias.clone()),
                _ => {
                    return Err(StorageError::Format(
                        "alias must be a string or null".into(),
                    ))
                }
            },
            verified: as_bool(required(dict, "verified")?)?,
            added_at: as_u64(required(dict, "added_at")?)?,
            auto_delete_ms: match dict.get("auto_delete_ms") {
                None | Some(Value::Null) => None,
                Some(value) => Some(as_u64(value)?),
            },
            group_id: as_id(required(dict, "group_id")?)?,
            messages: as_list(required(dict, "messages")?)?
                .iter()
                .map(PersistedMessage::from_value)
                .collect::<Result<_, _>>()?,
            attachments: match dict.get("attachments") {
                Some(value) => as_list(value)?
                    .iter()
                    .map(PersistedAttachment::from_value)
                    .collect::<Result<_, _>>()?,
                None => Vec::new(),
            },
            sharing_raw: match dict.get("sharing_raw") {
                Some(value) => as_list(value)?
                    .iter()
                    .map(|value| Ok(as_raw(value)?.to_vec()))
                    .collect::<Result<_, StorageError>>()?,
                None => Vec::new(),
            },
        })
    }
}

impl PersistedAttachment {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("contact_id", int_u32(self.contact_id)?),
            ("timestamp", int_u64(self.timestamp)?),
            ("content_type", Value::String(self.content_type.clone())),
            ("descriptor_length", int_u32(self.descriptor_length)?),
            ("raw", Value::Raw(self.raw.clone())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            group_id: as_id(required(dict, "group_id")?)?,
            contact_id: as_u32(required(dict, "contact_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            content_type: as_string(required(dict, "content_type")?)?.to_owned(),
            descriptor_length: as_u32(required(dict, "descriptor_length")?)?,
            raw: as_raw(required(dict, "raw")?)?.to_vec(),
        })
    }
}

impl PersistedFeedEntry {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::String(self.id.clone())),
            ("feed_id", int_u64(self.feed_id)?),
            ("title", Value::String(self.title.clone())),
            (
                "link",
                match &self.link {
                    Some(link) => Value::String(link.clone()),
                    None => Value::Null,
                },
            ),
            ("summary", Value::String(self.summary.clone())),
            (
                "published",
                match &self.published {
                    Some(published) => Value::String(published.clone()),
                    None => Value::Null,
                },
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_string(required(dict, "id")?)?.to_owned(),
            feed_id: as_u64(required(dict, "feed_id")?)?,
            title: as_string(required(dict, "title")?)?.to_owned(),
            link: match dict.get("link") {
                None | Some(Value::Null) => None,
                Some(value) => Some(as_string(value)?.to_owned()),
            },
            summary: as_string(required(dict, "summary")?)?.to_owned(),
            published: match dict.get("published") {
                None | Some(Value::Null) => None,
                Some(value) => Some(as_string(value)?.to_owned()),
            },
        })
    }
}

impl PersistedSharingState {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("target_kind", Value::Int(i64::from(self.target_kind))),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("contact_id", int_u32(self.contact_id)?),
            ("state", Value::Int(i64::from(self.state))),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            target_kind: u8::try_from(as_u64(required(dict, "target_kind")?)?)
                .map_err(|_| StorageError::Format("sharing target kind out of range".into()))?,
            group_id: as_id(required(dict, "group_id")?)?,
            contact_id: as_u32(required(dict, "contact_id")?)?,
            state: u8::try_from(as_u64(required(dict, "state")?)?)
                .map_err(|_| StorageError::Format("sharing state out of range".into()))?,
        })
    }
}

impl PersistedSharingInvitation {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("contact_id", int_u32(self.contact_id)?),
            ("target_kind", Value::Int(i64::from(self.target_kind))),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("name", Value::String(self.name.clone())),
            ("salt", Value::Raw(self.salt.clone())),
            ("creator", self.creator.to_value()?),
            ("inviter", Value::Raw(self.inviter.to_vec())),
            ("timestamp", int_u64(self.timestamp)?),
            ("status", Value::Int(i64::from(self.status))),
            (
                "creator_signature",
                match &self.creator_signature {
                    Some(signature) => Value::Raw(signature.clone()),
                    None => Value::Null,
                },
            ),
            ("invite_timestamp", int_u64(self.invite_timestamp)?),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            contact_id: as_u32(required(dict, "contact_id")?)?,
            target_kind: u8::try_from(as_u64(required(dict, "target_kind")?)?)
                .map_err(|_| StorageError::Format("sharing target kind out of range".into()))?,
            group_id: as_id(required(dict, "group_id")?)?,
            name: as_string(required(dict, "name")?)?.to_owned(),
            salt: as_raw(required(dict, "salt")?)?.to_vec(),
            creator: PersistedAuthor::from_value(required(dict, "creator")?)?,
            inviter: as_id(required(dict, "inviter")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            status: u8::try_from(as_u64(required(dict, "status")?)?)
                .map_err(|_| StorageError::Format("sharing status out of range".into()))?,
            creator_signature: match dict.get("creator_signature") {
                None | Some(Value::Null) => None,
                Some(value) => Some(as_raw(value)?.to_vec()),
            },
            invite_timestamp: match dict.get("invite_timestamp") {
                Some(value) => as_u64(value)?,
                None => 0,
            },
        })
    }
}

impl PersistedShare {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("target_kind", Value::Int(i64::from(self.target_kind))),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("contact_id", int_u32(self.contact_id)?),
            ("timestamp", int_u64(self.timestamp)?),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        let target_kind = u8::try_from(as_u64(required(dict, "target_kind")?)?)
            .map_err(|_| StorageError::Format("share target kind out of range".into()))?;
        Ok(Self {
            target_kind,
            group_id: as_id(required(dict, "group_id")?)?,
            contact_id: as_u32(required(dict, "contact_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
        })
    }
}

impl PersistedIntroduction {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", int_u64(self.id)?),
            ("introducer", Value::Raw(self.introducer.to_vec())),
            ("first", Value::Raw(self.first.to_vec())),
            ("second", Value::Raw(self.second.to_vec())),
            ("message", Value::String(self.message.clone())),
            ("status", Value::Int(i64::from(self.status))),
            ("timestamp", int_u64(self.timestamp)?),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        let status = u8::try_from(as_u64(required(dict, "status")?)?)
            .map_err(|_| StorageError::Format("introduction status out of range".into()))?;
        Ok(Self {
            id: as_u64(required(dict, "id")?)?,
            introducer: as_id(required(dict, "introducer")?)?,
            first: as_id(required(dict, "first")?)?,
            second: as_id(required(dict, "second")?)?,
            message: as_string(required(dict, "message")?)?.to_owned(),
            status,
            timestamp: as_u64(required(dict, "timestamp")?)?,
        })
    }
}

impl PersistedPrivateGroupMessage {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("timestamp", int_u64(self.timestamp)?),
            ("text", Value::String(self.text.clone())),
            (
                "parent",
                match self.parent {
                    Some(parent) => Value::Raw(parent.to_vec()),
                    None => Value::Null,
                },
            ),
            ("local", Value::Bool(self.local)),
            ("raw", Value::Raw(self.raw.clone())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            group_id: as_id(required(dict, "group_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            text: as_string(required(dict, "text")?)?.to_owned(),
            parent: match dict.get("parent") {
                None | Some(Value::Null) => None,
                Some(value) => Some(as_id(value)?),
            },
            local: as_bool(required(dict, "local")?)?,
            raw: as_raw(required(dict, "raw")?)?.to_vec(),
        })
    }
}

impl PersistedAcceptInfo {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            (
                "ephemeral_public",
                Value::Raw(self.ephemeral_public.to_vec()),
            ),
            ("accept_timestamp", int_u64(self.accept_timestamp)?),
            ("transport_properties", self.transport_properties.clone()),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        let ephemeral_public = as_id(required(dict, "ephemeral_public")?)?;
        let accept_timestamp = as_u64(required(dict, "accept_timestamp")?)?;
        let transport_properties = required(dict, "transport_properties")?.clone();
        if !matches!(transport_properties, Value::Dictionary(_)) {
            return Err(StorageError::Format(
                "transport properties must be a dictionary".into(),
            ));
        }
        Ok(Self {
            ephemeral_public,
            accept_timestamp,
            transport_properties,
        })
    }
}

impl PersistedIntroductionSession {
    pub(crate) fn to_value(&self) -> Result<Value, StorageError> {
        let optional_accept = |accept: &Option<PersistedAcceptInfo>| match accept {
            Some(accept) => accept.to_value(),
            None => Ok(Value::Null),
        };
        let optional_id = |id: &Option<[u8; 32]>| match id {
            Some(id) => Value::Raw(id.to_vec()),
            None => Value::Null,
        };
        Ok(dict(vec![
            ("session_id", Value::Raw(self.session_id.to_vec())),
            ("introduction_id", int_u64(self.introduction_id)?),
            ("role", Value::Int(i64::from(self.role))),
            ("state", Value::Int(i64::from(self.state))),
            ("introducer", Value::Raw(self.introducer.to_vec())),
            ("local", Value::Raw(self.local.to_vec())),
            ("remote", Value::Raw(self.remote.to_vec())),
            ("remote_author", self.remote_author.to_value()?),
            ("contact_id", int_u64(u64::from(self.contact_id))?),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("local_accept", optional_accept(&self.local_accept)?),
            ("remote_accept", optional_accept(&self.remote_accept)?),
            ("ephemeral_secret", optional_id(&self.ephemeral_secret)),
            ("master_key", optional_id(&self.master_key)),
            ("mac_key", optional_id(&self.mac_key)),
            (
                "local_messages",
                Value::List(
                    self.local_messages
                        .iter()
                        .cloned()
                        .map(Value::Raw)
                        .collect(),
                ),
            ),
            (
                "remote_messages",
                Value::List(
                    self.remote_messages
                        .iter()
                        .cloned()
                        .map(Value::Raw)
                        .collect(),
                ),
            ),
        ]))
    }

    pub(crate) fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        let optional_accept =
            |value: Option<&Value>| -> Result<Option<PersistedAcceptInfo>, StorageError> {
                match value {
                    None | Some(Value::Null) => Ok(None),
                    Some(value) => PersistedAcceptInfo::from_value(value).map(Some),
                }
            };
        let optional_id = |value: Option<&Value>| -> Result<Option<[u8; 32]>, StorageError> {
            match value {
                None | Some(Value::Null) => Ok(None),
                Some(value) => as_id(value).map(Some),
            }
        };
        let messages = |value: &Value| -> Result<Vec<Vec<u8>>, StorageError> {
            as_list(value)?
                .iter()
                .map(|value| as_raw(value).map(ToOwned::to_owned))
                .collect()
        };
        Ok(Self {
            session_id: as_id(required(dict, "session_id")?)?,
            introduction_id: as_u64(required(dict, "introduction_id")?)?,
            role: u8::try_from(as_u64(required(dict, "role")?)?)
                .map_err(|_| StorageError::Format("role out of range".into()))?,
            state: u8::try_from(as_u64(required(dict, "state")?)?)
                .map_err(|_| StorageError::Format("state out of range".into()))?,
            introducer: as_id(required(dict, "introducer")?)?,
            local: as_id(required(dict, "local")?)?,
            remote: as_id(required(dict, "remote")?)?,
            remote_author: PersistedAuthor::from_value(required(dict, "remote_author")?)?,
            contact_id: u32::try_from(as_u64(required(dict, "contact_id")?)?)
                .map_err(|_| StorageError::Format("contact id out of range".into()))?,
            group_id: as_id(required(dict, "group_id")?)?,
            local_accept: optional_accept(dict.get("local_accept"))?,
            remote_accept: optional_accept(dict.get("remote_accept"))?,
            ephemeral_secret: optional_id(dict.get("ephemeral_secret"))?,
            master_key: optional_id(dict.get("master_key"))?,
            mac_key: optional_id(dict.get("mac_key"))?,
            local_messages: messages(required(dict, "local_messages")?)?,
            remote_messages: messages(required(dict, "remote_messages")?)?,
        })
    }
}

impl PersistedPrivateGroup {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("name", Value::String(self.name.clone())),
            ("salt", Value::Raw(self.salt.clone())),
            ("creator", self.creator.to_value()?),
            (
                "members",
                Value::List(
                    self.members
                        .iter()
                        .map(|member| Value::Raw(member.to_vec()))
                        .collect(),
                ),
            ),
            (
                "messages",
                Value::List(
                    self.messages
                        .iter()
                        .map(PersistedPrivateGroupMessage::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "joins",
                Value::List(
                    self.joins
                        .iter()
                        .map(|join| Value::Raw(join.clone()))
                        .collect(),
                ),
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        let members = as_list(required(dict, "members")?)?
            .iter()
            .map(as_id)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            name: as_string(required(dict, "name")?)?.to_owned(),
            salt: as_raw(required(dict, "salt")?)?.to_vec(),
            creator: PersistedAuthor::from_value(required(dict, "creator")?)?,
            members,
            messages: as_list(required(dict, "messages")?)?
                .iter()
                .map(PersistedPrivateGroupMessage::from_value)
                .collect::<Result<_, _>>()?,
            joins: match dict.get("joins") {
                Some(value) => as_list(value)?
                    .iter()
                    .map(|join| Ok(as_raw(join)?.to_vec()))
                    .collect::<Result<_, StorageError>>()?,
                None => Vec::new(),
            },
        })
    }
}

impl PersistedFeed {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", int_u64(self.id)?),
            ("url", Value::String(self.url.clone())),
            ("title", Value::String(self.title.clone())),
            ("blog_id", Value::Raw(self.blog_id.to_vec())),
            ("author", self.author.to_value()?),
            ("seed", Value::Raw(self.seed.to_vec())),
            (
                "entries",
                Value::List(
                    self.entries
                        .iter()
                        .map(PersistedFeedEntry::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_u64(required(dict, "id")?)?,
            url: as_string(required(dict, "url")?)?.to_owned(),
            title: as_string(required(dict, "title")?)?.to_owned(),
            blog_id: as_id(required(dict, "blog_id")?)?,
            author: PersistedAuthor::from_value(required(dict, "author")?)?,
            seed: as_id(required(dict, "seed")?)?,
            entries: as_list(required(dict, "entries")?)?
                .iter()
                .map(PersistedFeedEntry::from_value)
                .collect::<Result<_, _>>()?,
        })
    }
}

impl PersistedAvatar {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("author_id", Value::Raw(self.author_id.to_vec())),
            ("content_type", Value::String(self.content_type.clone())),
            ("data", Value::Raw(self.data.clone())),
            ("version", int_u64(self.version)?),
            (
                "raw",
                match &self.raw {
                    Some(raw) => Value::Raw(raw.clone()),
                    None => Value::Null,
                },
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            author_id: as_id(required(dict, "author_id")?)?,
            content_type: as_string(required(dict, "content_type")?)?.to_owned(),
            data: as_raw(required(dict, "data")?)?.to_vec(),
            version: as_u64(required(dict, "version")?)?,
            raw: match dict.get("raw") {
                Some(Value::Null) | None => None,
                Some(Value::Raw(raw)) => Some(raw.clone()),
                Some(_) => return Err(StorageError::Format("expected avatar raw bytes".into())),
            },
        })
    }
}

impl PersistedBlogPost {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("blog_id", Value::Raw(self.blog_id.to_vec())),
            ("timestamp", int_u64(self.timestamp)?),
            ("text", Value::String(self.text.clone())),
            ("local", Value::Bool(self.local)),
            ("read", Value::Bool(self.read)),
            ("raw", Value::Raw(self.raw.clone())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            blog_id: as_id(required(dict, "blog_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            text: as_string(required(dict, "text")?)?.to_owned(),
            local: as_bool(required(dict, "local")?)?,
            read: as_bool(required(dict, "read")?)?,
            raw: as_raw(required(dict, "raw")?)?.to_vec(),
        })
    }
}

impl PersistedBlogComment {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("blog_id", Value::Raw(self.blog_id.to_vec())),
            ("parent_id", Value::Raw(self.parent_id.to_vec())),
            ("timestamp", int_u64(self.timestamp)?),
            (
                "text",
                match &self.text {
                    Some(text) => Value::String(text.clone()),
                    None => Value::Null,
                },
            ),
            ("local", Value::Bool(self.local)),
            ("read", Value::Bool(self.read)),
            ("raw", Value::Raw(self.raw.clone())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            blog_id: as_id(required(dict, "blog_id")?)?,
            parent_id: as_id(required(dict, "parent_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            text: match required(dict, "text")? {
                Value::Null => None,
                Value::String(text) => Some(text.clone()),
                _ => return Err(StorageError::Format("expected optional string".into())),
            },
            local: as_bool(required(dict, "local")?)?,
            read: as_bool(required(dict, "read")?)?,
            raw: as_raw(required(dict, "raw")?)?.to_vec(),
        })
    }
}

impl PersistedBlog {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("author", self.author.to_value()?),
            ("rss_feed", Value::Bool(self.rss_feed)),
            (
                "posts",
                Value::List(
                    self.posts
                        .iter()
                        .map(PersistedBlogPost::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "comments",
                Value::List(
                    self.comments
                        .iter()
                        .map(PersistedBlogComment::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            author: PersistedAuthor::from_value(required(dict, "author")?)?,
            rss_feed: as_bool(required(dict, "rss_feed")?)?,
            posts: as_list(required(dict, "posts")?)?
                .iter()
                .map(PersistedBlogPost::from_value)
                .collect::<Result<_, _>>()?,
            comments: dict
                .get("comments")
                .map(|value| {
                    as_list(value).and_then(|comments| {
                        comments
                            .iter()
                            .map(PersistedBlogComment::from_value)
                            .collect()
                    })
                })
                .transpose()?
                .unwrap_or_default(),
        })
    }
}

impl PersistedForumPost {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("forum_id", Value::Raw(self.forum_id.to_vec())),
            ("timestamp", int_u64(self.timestamp)?),
            ("text", Value::String(self.text.clone())),
            (
                "parent",
                match self.parent {
                    Some(parent) => Value::Raw(parent.to_vec()),
                    None => Value::Null,
                },
            ),
            ("local", Value::Bool(self.local)),
            ("read", Value::Bool(self.read)),
            ("raw", Value::Raw(self.raw.clone())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            forum_id: as_id(required(dict, "forum_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            text: as_string(required(dict, "text")?)?.to_owned(),
            parent: match dict.get("parent") {
                None | Some(Value::Null) => None,
                Some(value) => Some(as_id(value)?),
            },
            local: as_bool(required(dict, "local")?)?,
            read: as_bool(required(dict, "read")?)?,
            raw: as_raw(required(dict, "raw")?)?.to_vec(),
        })
    }
}

impl PersistedForum {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("name", Value::String(self.name.clone())),
            ("salt", Value::Raw(self.salt.clone())),
            (
                "posts",
                Value::List(
                    self.posts
                        .iter()
                        .map(PersistedForumPost::to_value)
                        .collect::<Result<_, _>>()?,
                ),
            ),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            name: as_string(required(dict, "name")?)?.to_owned(),
            salt: as_raw(required(dict, "salt")?)?.to_vec(),
            posts: as_list(required(dict, "posts")?)?
                .iter()
                .map(PersistedForumPost::from_value)
                .collect::<Result<_, _>>()?,
        })
    }
}

impl PersistedMessage {
    fn to_value(&self) -> Result<Value, StorageError> {
        Ok(dict(vec![
            ("id", Value::Raw(self.id.to_vec())),
            ("group_id", Value::Raw(self.group_id.to_vec())),
            ("contact_id", int_u32(self.contact_id)?),
            ("timestamp", int_u64(self.timestamp)?),
            ("local", Value::Bool(self.local)),
            ("read", Value::Bool(self.read)),
            ("text", Value::String(self.text.clone())),
            ("raw", Value::Raw(self.raw.clone())),
        ]))
    }

    fn from_value(value: &Value) -> Result<Self, StorageError> {
        let dict = as_dict(value)?;
        Ok(Self {
            id: as_id(required(dict, "id")?)?,
            group_id: as_id(required(dict, "group_id")?)?,
            contact_id: as_u32(required(dict, "contact_id")?)?,
            timestamp: as_u64(required(dict, "timestamp")?)?,
            local: as_bool(required(dict, "local")?)?,
            read: as_bool(required(dict, "read")?)?,
            text: as_string(required(dict, "text")?)?.to_owned(),
            raw: as_raw(required(dict, "raw")?)?.to_vec(),
        })
    }
}

fn dict(entries: Vec<(&str, Value)>) -> Value {
    Value::Dictionary(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect::<BTreeMap<_, _>>(),
    )
}

fn required<'a>(dict: &'a BTreeMap<String, Value>, key: &str) -> Result<&'a Value, StorageError> {
    dict.get(key)
        .ok_or_else(|| StorageError::Format(format!("missing key {key}")))
}

fn as_dict(value: &Value) -> Result<&BTreeMap<String, Value>, StorageError> {
    match value {
        Value::Dictionary(dict) => Ok(dict),
        _ => Err(StorageError::Format("expected dictionary".into())),
    }
}

fn as_list(value: &Value) -> Result<&[Value], StorageError> {
    match value {
        Value::List(list) => Ok(list),
        _ => Err(StorageError::Format("expected list".into())),
    }
}

fn as_i64(value: &Value) -> Result<i64, StorageError> {
    match value {
        Value::Int(value) => Ok(*value),
        _ => Err(StorageError::Format("expected integer".into())),
    }
}

fn as_u64(value: &Value) -> Result<u64, StorageError> {
    let value = as_i64(value)?;
    u64::try_from(value).map_err(|_| StorageError::Format("negative integer".into()))
}

fn as_u32(value: &Value) -> Result<u32, StorageError> {
    let value = as_u64(value)?;
    u32::try_from(value).map_err(|_| StorageError::Format("integer out of range".into()))
}

fn as_bool(value: &Value) -> Result<bool, StorageError> {
    match value {
        Value::Bool(value) => Ok(*value),
        _ => Err(StorageError::Format("expected boolean".into())),
    }
}

fn as_string(value: &Value) -> Result<&str, StorageError> {
    match value {
        Value::String(value) => Ok(value),
        _ => Err(StorageError::Format("expected string".into())),
    }
}

fn as_raw(value: &Value) -> Result<&[u8], StorageError> {
    match value {
        Value::Raw(value) => Ok(value),
        _ => Err(StorageError::Format("expected raw bytes".into())),
    }
}

fn as_id(value: &Value) -> Result<[u8; 32], StorageError> {
    as_raw(value)?
        .try_into()
        .map_err(|_| StorageError::Format("expected 32-byte identifier".into()))
}

fn int_u32(value: u32) -> Result<Value, StorageError> {
    Ok(Value::Int(i64::from(value)))
}

fn int_u64(value: u64) -> Result<Value, StorageError> {
    let value = i64::try_from(value)
        .map_err(|_| StorageError::Format("integer does not fit BDF".into()))?;
    Ok(Value::Int(value))
}

/// Creates an encrypted file store from a path/password pair.
pub(crate) fn file_store(path: impl AsRef<Path>, password: &str) -> Arc<dyn BriarStore> {
    Arc::new(EncryptedFileStore::new(path.as_ref(), password))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample() -> PersistedState {
        PersistedState {
            identity: PersistedIdentity {
                author: PersistedAuthor {
                    id: [1; 32],
                    format_version: 1,
                    name: "alice".into(),
                    public_key: [2; 32],
                },
                signature_seed: [3; 32],
                handshake_secret: [4; 32],
                created_at: 42,
            },
            contacts: vec![PersistedContact {
                contact_id: 1,
                author: PersistedAuthor {
                    id: [5; 32],
                    format_version: 1,
                    name: "bob".into(),
                    public_key: [6; 32],
                },
                local_author_id: [1; 32],
                alias: Some("Bobby".into()),
                verified: true,
                added_at: 43,
                auto_delete_ms: Some(60_000),
                group_id: [7; 32],
                messages: vec![PersistedMessage {
                    id: [8; 32],
                    group_id: [7; 32],
                    contact_id: 1,
                    timestamp: 44,
                    local: true,
                    read: true,
                    text: "hello".into(),
                    raw: vec![9, 10, 11],
                }],
                sharing_raw: vec![vec![60, 61]],
                attachments: vec![PersistedAttachment {
                    id: [12; 32],
                    group_id: [7; 32],
                    contact_id: 1,
                    timestamp: 45,
                    content_type: "image/png".into(),
                    descriptor_length: 45,
                    raw: vec![13, 14, 15],
                }],
            }],
            blogs: vec![PersistedBlog {
                id: [20; 32],
                author: PersistedAuthor {
                    id: [1; 32],
                    format_version: 1,
                    name: "alice".into(),
                    public_key: [2; 32],
                },
                rss_feed: false,
                comments: Vec::new(),
                posts: vec![PersistedBlogPost {
                    id: [21; 32],
                    blog_id: [20; 32],
                    timestamp: 46,
                    text: "post".into(),
                    local: true,
                    read: true,
                    raw: vec![22, 23],
                }],
            }],
            forums: vec![PersistedForum {
                id: [30; 32],
                name: "forum".into(),
                salt: vec![31; 32],
                posts: vec![PersistedForumPost {
                    id: [32; 32],
                    forum_id: [30; 32],
                    timestamp: 47,
                    text: "forum post".into(),
                    parent: None,
                    local: true,
                    read: true,
                    raw: vec![33, 34],
                }],
            }],
            avatars: vec![PersistedAvatar {
                author_id: [1; 32],
                content_type: "image/png".into(),
                data: vec![40, 41],
                version: 48,
                raw: None,
            }],
            feeds: vec![PersistedFeed {
                id: 1,
                url: "https://example/feed".into(),
                title: "Feed".into(),
                blog_id: [22; 32],
                author: PersistedAuthor {
                    id: [23; 32],
                    format_version: 1,
                    name: "feed".into(),
                    public_key: [24; 32],
                },
                seed: [25; 32],
                entries: vec![PersistedFeedEntry {
                    id: "entry-1".into(),
                    feed_id: 1,
                    title: "Entry".into(),
                    link: Some("https://example/1".into()),
                    summary: "Summary".into(),
                    published: Some("2024-01-01".into()),
                }],
            }],
            private_groups: vec![PersistedPrivateGroup {
                id: [50; 32],
                name: "private".into(),
                salt: vec![51; 32],
                creator: PersistedAuthor {
                    id: [1; 32],
                    format_version: 1,
                    name: "alice".into(),
                    public_key: [2; 32],
                },
                members: vec![[1; 32], [5; 32]],
                messages: vec![PersistedPrivateGroupMessage {
                    id: [52; 32],
                    group_id: [50; 32],
                    timestamp: 49,
                    text: "group post".into(),
                    parent: None,
                    local: true,
                    raw: vec![53, 54],
                }],
                joins: vec![vec![55, 56]],
            }],
            introductions: vec![PersistedIntroduction {
                id: 1,
                introducer: [1; 32],
                first: [5; 32],
                second: [6; 32],
                message: "meet".into(),
                status: 0,
                timestamp: 50,
            }],
            introduction_sessions: Vec::new(),
            sharing_invitations: vec![PersistedSharingInvitation {
                id: [70; 32],
                contact_id: 1,
                target_kind: 1,
                group_id: [30; 32],
                name: "forum".into(),
                salt: vec![31; 32],
                creator: PersistedAuthor {
                    id: [1; 32],
                    format_version: 1,
                    name: "alice".into(),
                    public_key: [2; 32],
                },
                inviter: [1; 32],
                timestamp: 52,
                status: 0,
                creator_signature: None,
                invite_timestamp: 0,
            }],
            shares: vec![PersistedShare {
                target_kind: 1,
                group_id: [30; 32],
                contact_id: 1,
                timestamp: 51,
            }],
            sharing_states: vec![PersistedSharingState {
                target_kind: 1,
                group_id: [30; 32],
                contact_id: 1,
                state: 3,
            }],
            next_feed_id: 2,
            next_introduction_id: 2,
            next_contact_id: 2,
        }
    }

    fn temp_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("briar-store-{nanos}.bin"))
    }

    #[test]
    fn bdf_round_trip() {
        let state = sample();
        let bytes = state.to_bytes().unwrap();
        assert_eq!(PersistedState::from_bytes(&bytes).unwrap(), state);
    }

    #[test]
    fn sqlcipher_round_trip_and_wrong_password() {
        let path = temp_path();
        let store = crate::storage_relational::relational_sqlcipher_store(&path, "password");
        store.save(&sample()).unwrap();
        assert_eq!(store.load().unwrap(), Some(sample()));

        let wrong = crate::storage_relational::relational_sqlcipher_store(&path, "wrong");
        assert!(wrong.load().is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn sqlcipher_schema_uses_entity_tables() {
        let path = temp_path();
        let store = crate::storage_relational::relational_sqlcipher_store(&path, "password");
        store.save(&sample()).unwrap();
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.pragma_update(None, "key", "password").unwrap();
        let mut stmt = connection
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in [
            "identity",
            "contacts",
            "messages",
            "attachments",
            "sharing_messages",
            "blogs",
            "blog_posts",
            "blog_comments",
            "forums",
            "forum_posts",
            "private_groups",
            "private_group_members",
            "private_group_messages",
            "private_group_joins",
            "avatars",
            "feeds",
            "feed_entries",
            "introductions",
            "introduction_sessions",
            "shares",
            "sharing_invitations",
            "sharing_states",
        ] {
            assert!(
                tables.iter().any(|name| name == table),
                "missing table {table}"
            );
        }
        assert!(!tables.iter().any(|name| name == "briar_state"));
        let contacts: u64 = connection
            .query_row("SELECT COUNT(*) FROM contacts", [], |row| row.get(0))
            .unwrap();
        assert!(contacts > 0);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn sqlcipher_file_does_not_expose_plaintext_or_password() {
        let path = temp_path();
        let store = crate::storage_relational::relational_sqlcipher_store(&path, "password");
        store.save(&sample()).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes.windows(5).any(|window| window == b"alice"));
        assert!(!bytes.windows(8).any(|window| window == b"password"));
        assert!(!bytes.windows(5).any(|window| window == b"hello"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn file_round_trip_and_wrong_password() {
        let path = temp_path();
        let store = EncryptedFileStore::new(&path, "password");
        store.save(&sample()).unwrap();
        assert_eq!(store.load().unwrap(), Some(sample()));

        let wrong = EncryptedFileStore::new(&path, "wrong");
        assert!(wrong.load().is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_file_loads_none() {
        let store = EncryptedFileStore::new(temp_path(), "password");
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn corrupt_file_is_rejected() {
        let path = temp_path();
        fs::write(&path, b"not a store").unwrap();
        let store = EncryptedFileStore::new(&path, "password");
        assert!(store.load().is_err());
        fs::remove_file(path).unwrap();
    }
}
