use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, RwLock};

use bramble_api::crypto::CryptoService;
use bramble_api::identity::{
    Author, AuthorId, Identity as CoreIdentity, IdentityError, LocalAuthor,
};
use bramble_api::keyagreement::{
    perform as perform_bqp, KeyAgreementCrypto, KeyAgreementRole, Payload,
};
use bramble_bdf::Value;
use bramble_core::contact_exchange::{exchange_contact_info, ContactExchangeContext};
use bramble_core::crypto::DefaultCrypto;
use bramble_core::{perform_bhp, BrambleCore, DefaultKeyAgreementCrypto};
use bramble_crypto::{
    AgreementKeyPair, AgreementPublicKey, Signature, SignatureKeyPair, SignaturePublicKey,
};
use bramble_sync::{
    ClientId, GroupId, Message, Offer, SyncRecordReader, SyncRecordWriter, Versions,
    MAX_MESSAGE_BODY_LENGTH, SUPPORTED_VERSIONS,
};
use briar_api::{
    Attachment, AttachmentHeader, Avatar, Blog, BlogComment, BlogPost, BriarClient, BriarError,
    BriarEvent, Capabilities, Contact, ContactId, Conversation, ConversationMessage, EventListener,
    Feed, FeedEntry, FeedId, Forum, ForumPost, Introduction, IntroductionStatus, LocalIdentity,
    MessageId as ApiMessageId, PrivateGroup, PrivateGroupMessage, Share, ShareTarget,
    SharedGroupDescriptor, SharingInvitation, SharingInvitationStatus, SharingState, Subscription,
    FORUM_SALT_LENGTH, MAX_ATTACHMENTS_PER_MESSAGE, MAX_ATTACHMENT_CONTENT_TYPE_LENGTH,
    MAX_AVATAR_CONTENT_TYPE_LENGTH, MAX_AVATAR_SIZE, MAX_BLOG_COMMENT_TEXT_LENGTH,
    MAX_BLOG_POST_TEXT_LENGTH, MAX_FEED_TITLE_LENGTH, MAX_FEED_URL_LENGTH, MAX_FORUM_NAME_LENGTH,
    MAX_FORUM_POST_TEXT_LENGTH, MAX_INTRODUCTION_MESSAGE_LENGTH, MAX_PRIVATE_GROUP_NAME_LENGTH,
    MAX_PRIVATE_GROUP_POST_TEXT_LENGTH, MAX_PRIVATE_MESSAGE_TEXT_LENGTH, PRIVATE_GROUP_SALT_LENGTH,
};

use crate::introduction::{
    self as intro, AcceptInfo, AcceptMessage, ActivateMessage, AuthMessage, DeclineMessage,
    IntroductionMessage, RequestMessage,
};
use crate::storage::{
    file_store, BriarStore, InMemoryStore, PersistedAcceptInfo, PersistedAttachment,
    PersistedAuthor, PersistedAvatar, PersistedBlog, PersistedBlogComment, PersistedBlogPost,
    PersistedContact, PersistedFeed, PersistedFeedEntry, PersistedForum, PersistedForumPost,
    PersistedIdentity, PersistedIntroduction, PersistedIntroductionSession, PersistedMessage,
    PersistedPrivateGroup, PersistedPrivateGroupMessage, PersistedShare,
    PersistedSharingInvitation, PersistedSharingState, PersistedState, StorageError,
};

const MESSAGING_CLIENT_ID: &str = "org.briarproject.briar.messaging";
const MESSAGING_MAJOR_VERSION: u32 = 0;
const PRIVATE_MESSAGE_TYPE: i64 = 0;
const ATTACHMENT_MESSAGE_TYPE: i64 = 1;
const BLOG_CLIENT_ID: &str = "org.briarproject.briar.blog";
const BLOG_MAJOR_VERSION: u32 = 0;
const BLOG_POST_SIGNING_LABEL: &str = "org.briarproject.briar.blog/POST";
const BLOG_COMMENT_SIGNING_LABEL: &str = "org.briarproject.briar.blog/COMMENT";
const BLOG_POST_TYPE: i64 = 0;
const BLOG_COMMENT_TYPE: i64 = 1;
const FORUM_CLIENT_ID: &str = "org.briarproject.briar.forum";
const FORUM_MAJOR_VERSION: u32 = 0;
const FORUM_POST_SIGNING_LABEL: &str = "org.briarproject.briar.forum/POST";
const AVATAR_CLIENT_ID: &str = "org.briarproject.briar.avatar";
const AVATAR_MAJOR_VERSION: u32 = 0;
const AVATAR_UPDATE_TYPE: i64 = 0;
const PRIVATE_GROUP_CLIENT_ID: &str = "org.briarproject.briar.privategroup";
const PRIVATE_GROUP_MAJOR_VERSION: u32 = 0;
const PRIVATE_GROUP_POST_SIGNING_LABEL: &str = "org.briarproject.briar.privategroup/POST";
const PRIVATE_GROUP_POST_TYPE: i64 = 1;
const PRIVATE_GROUP_JOIN_LABEL: &str = "org.briarproject.briar.privategroup.invitation/JOIN";
const PRIVATE_GROUP_INVITE_LABEL: &str = "org.briarproject.briar.privategroup.invitation/INVITE";

struct ContactRecord {
    contact: Contact,
    group: GroupId,
    messages: Vec<StoredMessage>,
    attachments: BTreeMap<ApiMessageId, StoredAttachment>,
    sharing_messages: Vec<Message>,
}

struct StoredAttachment {
    header: AttachmentHeader,
    contact_id: ContactId,
    timestamp: u64,
    descriptor_length: usize,
    sync_message: Message,
}

struct BlogRecord {
    blog: Blog,
    posts: Vec<StoredBlogPost>,
    comments: Vec<StoredBlogComment>,
}

struct StoredBlogPost {
    post: BlogPost,
    sync_message: Message,
}

struct StoredBlogComment {
    comment: BlogComment,
    sync_message: Message,
}

struct ForumRecord {
    forum: Forum,
    posts: Vec<StoredForumPost>,
}

struct StoredForumPost {
    post: ForumPost,
    sync_message: Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IntroductionRole {
    Introducer,
    Introducee,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IntroductionState {
    AwaitResponse,
    AwaitAccept,
    AwaitAuth,
    AwaitActivate,
    Complete,
    Declined,
}

struct IntroductionSession {
    session_id: [u8; 32],
    introduction_id: u64,
    role: IntroductionRole,
    state: IntroductionState,
    introducer: AuthorId,
    local: AuthorId,
    remote: AuthorId,
    remote_author: Author,
    contact_id: ContactId,
    group_id: GroupId,
    local_accept: Option<AcceptInfo>,
    remote_accept: Option<AcceptInfo>,
    ephemeral: Option<AgreementKeyPair>,
    master_key: Option<bramble_crypto::SecretKey>,
    mac_key: Option<bramble_crypto::SecretKey>,
    local_messages: Vec<Message>,
    remote_messages: Vec<Message>,
}

struct FeedRecord {
    feed: Feed,
    author: Author,
    seed: [u8; 32],
    entries: Vec<FeedEntry>,
}

struct PrivateGroupRecord {
    group: PrivateGroup,
    messages: Vec<StoredPrivateGroupMessage>,
    joins: Vec<Message>,
}

struct StoredPrivateGroupMessage {
    message: PrivateGroupMessage,
    sync_message: Message,
}

struct StoredMessage {
    message: ConversationMessage,
    sync_message: Message,
}

struct State {
    identity: CoreIdentity,
    running: bool,
    contacts: BTreeMap<u32, ContactRecord>,
    blogs: BTreeMap<GroupId, BlogRecord>,
    forums: BTreeMap<GroupId, ForumRecord>,
    avatars: BTreeMap<AuthorId, Avatar>,
    avatar_messages: BTreeMap<AuthorId, Message>,
    feeds: BTreeMap<FeedId, FeedRecord>,
    private_groups: BTreeMap<GroupId, PrivateGroupRecord>,
    introductions: BTreeMap<u64, Introduction>,
    introduction_sessions: BTreeMap<([u8; 32], u32), IntroductionSession>,
    shares: BTreeMap<(u8, GroupId, ContactId), Share>,
    sharing_invitations: BTreeMap<ApiMessageId, SharingInvitation>,
    sharing_states: BTreeMap<(u8, GroupId, ContactId), SharingState>,
    next_feed_id: u64,
    next_introduction_id: u64,
    next_contact_id: u32,
    listeners: BTreeMap<u64, Arc<dyn EventListener>>,
    next_listener_id: u64,
}

/// Inputs for a TCP handshake. BQP payloads and the peer's static handshake
/// public key are exchanged out of band (rendezvous/QR in a real transport).
pub struct LanHandshakeParams<'a> {
    pub bqp_keypair: &'a AgreementKeyPair,
    pub our_bqp_payload: &'a Payload,
    pub their_bqp_payload: &'a Payload,
    pub role: KeyAgreementRole,
    pub their_static_public_key: &'a AgreementPublicKey,
}

/// In-memory core exposing the platform-independent `BriarClient` contract.
pub struct InMemoryBriar {
    core: BrambleCore,
    state: Arc<RwLock<State>>,
    store: Arc<dyn BriarStore>,
}

impl InMemoryBriar {
    fn purge_expired(&self) -> Result<(), BriarError> {
        let now = self.core.clock().current_time_millis();
        let removed = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let mut removed = Vec::new();
            for record in state.contacts.values_mut() {
                let Some(ttl) = record.contact.auto_delete_ms else {
                    continue;
                };
                let contact_id = record.contact.id;
                let mut kept = Vec::with_capacity(record.messages.len());
                for stored in record.messages.drain(..) {
                    let expired = stored
                        .message
                        .timestamp
                        .checked_add(ttl)
                        .is_some_and(|expires_at| expires_at <= now);
                    if expired {
                        removed.push((contact_id, stored.message.id));
                    } else {
                        kept.push(stored);
                    }
                }
                record.messages = kept;
            }
            removed
        };
        if !removed.is_empty() {
            self.persist()?;
            for (contact_id, message_id) in removed {
                self.broadcast(&BriarEvent::ConversationMessageRemoved {
                    contact_id,
                    message_id,
                });
            }
        }
        Ok(())
    }

    pub fn new(name: &str) -> Result<Self, BriarError> {
        Self::with_store(name, BrambleCore::new(), Arc::new(InMemoryStore::default()))
    }

    /// Opens an encrypted file-backed core. If the file does not exist, a new
    /// identity is created; otherwise the existing identity, contacts, and
    /// messages are loaded.
    pub fn open(path: impl AsRef<Path>, name: &str, password: &str) -> Result<Self, BriarError> {
        Self::with_store(name, BrambleCore::new(), file_store(path, password))
    }

    /// Opens a SQLCipher-backed core with normalized entity tables.
    ///
    /// The legacy snapshot schema is not read; databases created by this
    /// version use one table per entity (contacts, messages, blogs, ...).
    pub fn open_sqlcipher(
        path: impl AsRef<Path>,
        name: &str,
        password: &str,
    ) -> Result<Self, BriarError> {
        Self::with_store(
            name,
            BrambleCore::new(),
            crate::storage_relational::relational_sqlcipher_store(path, password),
        )
    }

    pub fn with_core(name: &str, core: BrambleCore) -> Result<Self, BriarError> {
        Self::with_store(name, core, Arc::new(InMemoryStore::default()))
    }

    fn with_store(
        name: &str,
        core: BrambleCore,
        store: Arc<dyn BriarStore>,
    ) -> Result<Self, BriarError> {
        if let Some(persisted) = store.load().map_err(map_storage)? {
            let state = restore_state(persisted, &core)?;
            let client = Self {
                core,
                state: Arc::new(RwLock::new(state)),
                store,
            };
            client.ensure_local_blog()?;
            client.persist()?;
            return Ok(client);
        }
        let created_at = core.clock().current_time_millis();
        let identity = core
            .identities()
            .create_identity(name, created_at)
            .map_err(map_identity)?;
        let client = Self {
            core,
            state: Arc::new(RwLock::new(State {
                identity,
                running: false,
                contacts: BTreeMap::new(),
                blogs: BTreeMap::new(),
                forums: BTreeMap::new(),
                avatars: BTreeMap::new(),
                avatar_messages: BTreeMap::new(),
                feeds: BTreeMap::new(),
                private_groups: BTreeMap::new(),
                introductions: BTreeMap::new(),
                introduction_sessions: BTreeMap::new(),
                shares: BTreeMap::new(),
                sharing_invitations: BTreeMap::new(),
                sharing_states: BTreeMap::new(),
                next_feed_id: 1,
                next_introduction_id: 1,
                next_contact_id: 1,
                listeners: BTreeMap::new(),
                next_listener_id: 1,
            })),
            store,
        };
        client.ensure_local_blog()?;
        client.persist()?;
        Ok(client)
    }

    fn persist(&self) -> Result<(), BriarError> {
        let snapshot = {
            let state = self.state.read().expect("briar state lock poisoned");
            snapshot_state(&state, &self.core)
        };
        self.store.save(&snapshot).map_err(map_storage)
    }

    fn ensure_local_blog(&self) -> Result<(), BriarError> {
        let (author, descriptor) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let author = state.identity.author().clone();
            let descriptor = bramble_bdf::to_vec(&Value::List(vec![
                author_to_value(&author),
                Value::Bool(false),
            ]));
            (author, descriptor)
        };
        let client_id = ClientId::new(BLOG_CLIENT_ID)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let group = self
            .core
            .groups()
            .create_group(&client_id, BLOG_MAJOR_VERSION, &descriptor)
            .map_err(map_sync)?;
        let mut state = self.state.write().expect("briar state lock poisoned");
        if !state.blogs.contains_key(group.id()) {
            state.blogs.insert(
                *group.id(),
                BlogRecord {
                    blog: Blog {
                        id: *group.id(),
                        author,
                        rss_feed: false,
                    },
                    posts: Vec::new(),
                    comments: Vec::new(),
                },
            );
        }
        Ok(())
    }

    pub fn core(&self) -> &BrambleCore {
        &self.core
    }

    fn ensure_running(&self) -> Result<(), BriarError> {
        if self
            .state
            .read()
            .expect("briar state lock poisoned")
            .running
        {
            Ok(())
        } else {
            Err(BriarError::NotRunning)
        }
    }

    fn local_identity(&self) -> LocalIdentity {
        let state = self.state.read().expect("briar state lock poisoned");
        LocalIdentity {
            author: state.identity.author().clone(),
            created_at: state.identity.created_at(),
        }
    }

    fn broadcast(&self, event: &BriarEvent) {
        let listeners: Vec<_> = {
            let state = self.state.read().expect("briar state lock poisoned");
            state.listeners.values().cloned().collect()
        };
        for listener in listeners {
            listener.on_event(event);
        }
    }

    fn contact_record(&self, contact_id: ContactId) -> Result<ContactRecordView, BriarError> {
        let state = self.state.read().expect("briar state lock poisoned");
        let record = state
            .contacts
            .get(&contact_id.get())
            .ok_or(BriarError::NotFound)?;
        Ok(ContactRecordView {
            contact: record.contact.clone(),
            messages: record
                .messages
                .iter()
                .map(|stored| stored.message.clone())
                .collect(),
        })
    }
}

struct ContactRecordView {
    contact: Contact,
    messages: Vec<ConversationMessage>,
}

impl BriarClient for InMemoryBriar {
    fn start(&self) -> Result<(), BriarError> {
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if state.running {
                return Err(BriarError::AlreadyRunning);
            }
            state.running = true;
        }
        let identity = self.local_identity();
        self.broadcast(&BriarEvent::IdentityReady(identity));
        self.broadcast(&BriarEvent::CoreStarted);
        Ok(())
    }

    fn stop(&self) -> Result<(), BriarError> {
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if !state.running {
                return Err(BriarError::NotRunning);
            }
            state.running = false;
        }
        self.broadcast(&BriarEvent::CoreStopped);
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.state
            .read()
            .expect("briar state lock poisoned")
            .running
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            messaging: true,
            attachments: true,
            blogs: true,
            forums: true,
            avatars: true,
            feeds: true,
            private_groups: true,
            introductions: true,
            sharing: true,
            auto_delete: true,
            ..Capabilities::default()
        }
    }

    fn identity(&self) -> Result<LocalIdentity, BriarError> {
        Ok(self.local_identity())
    }

    fn contacts(&self) -> Result<Vec<Contact>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .contacts
            .values()
            .map(|record| record.contact.clone())
            .collect())
    }

    fn contact(&self, contact_id: ContactId) -> Result<Contact, BriarError> {
        self.ensure_running()?;
        Ok(self.contact_record(contact_id)?.contact)
    }

    fn add_contact(
        &self,
        author: Author,
        alias: Option<String>,
        verified: bool,
    ) -> Result<Contact, BriarError> {
        self.ensure_running()?;
        validate_author(&self.core, &author)?;
        validate_alias(&alias)?;

        let (local_author_id, descriptor) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let local_author_id = *state.identity.author().id();
            let remote_author_id = *author.id();
            let (first, second) = if local_author_id < remote_author_id {
                (local_author_id, remote_author_id)
            } else {
                (remote_author_id, local_author_id)
            };
            let descriptor = bramble_bdf::to_vec(&Value::List(vec![
                Value::Raw(first.as_bytes().to_vec()),
                Value::Raw(second.as_bytes().to_vec()),
            ]));
            (local_author_id, descriptor)
        };

        let client_id = ClientId::new(MESSAGING_CLIENT_ID)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let group = self
            .core
            .groups()
            .create_group(&client_id, MESSAGING_MAJOR_VERSION, &descriptor)
            .map_err(map_sync)?;

        let contact = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if state
                .contacts
                .values()
                .any(|record| record.contact.author.id() == author.id())
            {
                return Err(BriarError::Conflict(
                    "contact with this author already exists".into(),
                ));
            }
            let contact_id = state.next_contact_id;
            state.next_contact_id = state
                .next_contact_id
                .checked_add(1)
                .ok_or_else(|| BriarError::Internal("contact ID space exhausted".into()))?;
            let contact = Contact {
                id: ContactId::new(contact_id),
                author,
                local_author_id,
                alias,
                verified,
                added_at: self.core.clock().current_time_millis(),
                auto_delete_ms: None,
            };
            state.contacts.insert(
                contact_id,
                ContactRecord {
                    contact: contact.clone(),
                    group: *group.id(),
                    messages: Vec::new(),
                    attachments: BTreeMap::new(),
                    sharing_messages: Vec::new(),
                },
            );
            contact
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ContactAdded(contact.clone()));
        Ok(contact)
    }

    fn set_contact_alias(
        &self,
        contact_id: ContactId,
        alias: Option<String>,
    ) -> Result<Contact, BriarError> {
        self.ensure_running()?;
        validate_alias(&alias)?;
        let contact = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            record.contact.alias = alias;
            record.contact.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ContactUpdated(contact.clone()));
        Ok(contact)
    }

    fn set_contact_verified(
        &self,
        contact_id: ContactId,
        verified: bool,
    ) -> Result<Contact, BriarError> {
        self.ensure_running()?;
        let contact = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            record.contact.verified = verified;
            record.contact.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ContactUpdated(contact.clone()));
        Ok(contact)
    }

    fn set_auto_delete(
        &self,
        contact_id: ContactId,
        auto_delete_ms: Option<u64>,
    ) -> Result<Contact, BriarError> {
        self.ensure_running()?;
        if auto_delete_ms == Some(0) {
            return Err(BriarError::InvalidArgument(
                "auto-delete interval must be positive".into(),
            ));
        }
        let contact = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            record.contact.auto_delete_ms = auto_delete_ms;
            record.contact.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ContactUpdated(contact.clone()));
        self.purge_expired()?;
        Ok(contact)
    }

    fn remove_contact(&self, contact_id: ContactId) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if state.contacts.remove(&contact_id.get()).is_none() {
                return Err(BriarError::NotFound);
            }
        }
        self.persist()?;
        self.broadcast(&BriarEvent::ContactRemoved(contact_id));
        Ok(())
    }

    fn conversations(&self) -> Result<Vec<Conversation>, BriarError> {
        self.ensure_running()?;
        self.purge_expired()?;
        let state = self.state.read().expect("briar state lock poisoned");
        let mut conversations: Vec<_> = state
            .contacts
            .values()
            .map(|record| {
                let last_message_at = record
                    .messages
                    .last()
                    .map(|stored| stored.message.timestamp);
                let unread_count = record
                    .messages
                    .iter()
                    .filter(|stored| !stored.message.local && !stored.message.read)
                    .count() as u32;
                Conversation {
                    contact_id: record.contact.id,
                    group_id: record.group,
                    last_message_at,
                    unread_count,
                }
            })
            .collect();
        conversations.sort_by(|a, b| {
            b.last_message_at
                .cmp(&a.last_message_at)
                .then_with(|| a.contact_id.cmp(&b.contact_id))
        });
        Ok(conversations)
    }

    fn messages(&self, contact_id: ContactId) -> Result<Vec<ConversationMessage>, BriarError> {
        self.ensure_running()?;
        self.purge_expired()?;
        Ok(self.contact_record(contact_id)?.messages)
    }

    fn send_message(
        &self,
        contact_id: ContactId,
        text: &str,
    ) -> Result<ConversationMessage, BriarError> {
        self.ensure_running()?;
        self.purge_expired()?;
        if text.len() > MAX_PRIVATE_MESSAGE_TEXT_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "text exceeds {MAX_PRIVATE_MESSAGE_TEXT_LENGTH} UTF-8 bytes"
            )));
        }

        let body = bramble_bdf::to_vec(&Value::List(vec![Value::String(text.to_owned())]));
        let message = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            let now = self.core.clock().current_time_millis();
            let last = record
                .messages
                .last()
                .map(|stored| stored.message.timestamp)
                .unwrap_or(0);
            let timestamp = now.max(last.saturating_add(1));
            let sync_message = self
                .core
                .messages()
                .create_message(&record.group, timestamp, &body)
                .map_err(map_sync)?;
            let message = ConversationMessage {
                id: *sync_message.id(),
                contact_id,
                group_id: record.group,
                timestamp,
                local: true,
                read: true,
                text: text.to_owned(),
                attachments: Vec::new(),
            };
            record.messages.push(StoredMessage {
                message: message.clone(),
                sync_message,
            });
            message
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ConversationMessageAdded(message.clone()));
        Ok(message)
    }

    fn add_attachment(
        &self,
        contact_id: ContactId,
        content_type: &str,
        data: &[u8],
    ) -> Result<Attachment, BriarError> {
        self.ensure_running()?;
        validate_content_type(content_type)?;
        let descriptor = encode_attachment_descriptor(content_type);
        if descriptor.len().saturating_add(data.len()) > MAX_MESSAGE_BODY_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "attachment exceeds {MAX_MESSAGE_BODY_LENGTH} bytes including descriptor"
            )));
        }
        let mut body = Vec::with_capacity(descriptor.len() + data.len());
        body.extend_from_slice(&descriptor);
        body.extend_from_slice(data);

        let (attachment, sync_message) = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            let timestamp = self.core.clock().current_time_millis();
            let sync_message = self
                .core
                .messages()
                .create_message(&record.group, timestamp, &body)
                .map_err(map_sync)?;
            let header = AttachmentHeader {
                message_id: *sync_message.id(),
                content_type: content_type.to_owned(),
            };
            let attachment = Attachment {
                header: header.clone(),
                contact_id,
                timestamp,
                size: data.len() as u64,
            };
            if record.attachments.contains_key(&header.message_id) {
                return Err(BriarError::Conflict(
                    "attachment with this message ID already exists".into(),
                ));
            }
            record.attachments.insert(
                header.message_id,
                StoredAttachment {
                    header,
                    contact_id,
                    timestamp,
                    descriptor_length: descriptor.len(),
                    sync_message: sync_message.clone(),
                },
            );
            (attachment, sync_message)
        };
        let _ = sync_message;
        self.persist()?;
        Ok(attachment)
    }

    fn attachment(
        &self,
        contact_id: ContactId,
        attachment_id: ApiMessageId,
    ) -> Result<Vec<u8>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        let record = state
            .contacts
            .get(&contact_id.get())
            .ok_or(BriarError::NotFound)?;
        let attachment = record
            .attachments
            .get(&attachment_id)
            .ok_or(BriarError::NotFound)?;
        let body = attachment.sync_message.body();
        body.get(attachment.descriptor_length..)
            .map(|data| data.to_vec())
            .ok_or_else(|| BriarError::Storage("attachment descriptor is out of range".into()))
    }

    fn delete_attachment(
        &self,
        contact_id: ContactId,
        attachment_id: ApiMessageId,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            if record.attachments.remove(&attachment_id).is_none() {
                return Err(BriarError::NotFound);
            }
        }
        self.persist()?;
        Ok(())
    }

    fn send_message_with_attachments(
        &self,
        contact_id: ContactId,
        text: Option<&str>,
        attachment_ids: &[ApiMessageId],
    ) -> Result<ConversationMessage, BriarError> {
        self.ensure_running()?;
        self.purge_expired()?;
        if let Some(text) = text {
            if text.len() > MAX_PRIVATE_MESSAGE_TEXT_LENGTH {
                return Err(BriarError::InvalidArgument(format!(
                    "text exceeds {MAX_PRIVATE_MESSAGE_TEXT_LENGTH} UTF-8 bytes"
                )));
            }
        }
        if text.is_none() && attachment_ids.is_empty() {
            return Err(BriarError::InvalidArgument(
                "message must have text or at least one attachment".into(),
            ));
        }
        if attachment_ids.len() > MAX_ATTACHMENTS_PER_MESSAGE {
            return Err(BriarError::InvalidArgument(format!(
                "at most {MAX_ATTACHMENTS_PER_MESSAGE} attachments are allowed"
            )));
        }

        let message = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            let mut headers = Vec::with_capacity(attachment_ids.len());
            for id in attachment_ids {
                let attachment = record.attachments.get(id).ok_or(BriarError::NotFound)?;
                headers.push(attachment.header.clone());
            }
            let body = encode_private_message_body(text, &headers);
            let now = self.core.clock().current_time_millis();
            let last = record
                .messages
                .last()
                .map(|stored| stored.message.timestamp)
                .unwrap_or(0);
            let timestamp = now.max(last.saturating_add(1));
            let sync_message = self
                .core
                .messages()
                .create_message(&record.group, timestamp, &body)
                .map_err(map_sync)?;
            let message = ConversationMessage {
                id: *sync_message.id(),
                contact_id,
                group_id: record.group,
                timestamp,
                local: true,
                read: true,
                text: text.unwrap_or_default().to_owned(),
                attachments: headers,
            };
            record.messages.push(StoredMessage {
                message: message.clone(),
                sync_message,
            });
            message
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ConversationMessageAdded(message.clone()));
        Ok(message)
    }

    fn mark_read(
        &self,
        contact_id: ContactId,
        message_id: ApiMessageId,
        read: bool,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        self.purge_expired()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            let message = record
                .messages
                .iter_mut()
                .find(|stored| stored.message.id == message_id)
                .ok_or(BriarError::NotFound)?;
            message.message.read = read;
        }
        self.persist()?;
        self.broadcast(&BriarEvent::ConversationMessageRead {
            contact_id,
            message_id,
            read,
        });
        Ok(())
    }

    fn blogs(&self) -> Result<Vec<Blog>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .blogs
            .values()
            .map(|record| record.blog.clone())
            .collect())
    }

    fn blog(&self, blog_id: GroupId) -> Result<Blog, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .blogs
            .get(&blog_id)
            .map(|record| record.blog.clone())
            .ok_or(BriarError::NotFound)
    }

    fn create_blog_post(&self, blog_id: GroupId, text: &str) -> Result<BlogPost, BriarError> {
        self.ensure_running()?;
        if text.len() > MAX_BLOG_POST_TEXT_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "blog post exceeds {MAX_BLOG_POST_TEXT_LENGTH} UTF-8 bytes"
            )));
        }
        let (author, seed, last_timestamp) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let record = state.blogs.get(&blog_id).ok_or(BriarError::NotFound)?;
            let local_author = state.identity.author();
            if record.blog.author.id() != local_author.id() {
                return Err(BriarError::Unsupported(
                    "only the local author's blog can be posted to".into(),
                ));
            }
            (
                local_author.clone(),
                state.identity.local_author().keypair().to_seed_bytes(),
                record
                    .posts
                    .last()
                    .map(|stored| stored.post.timestamp)
                    .unwrap_or(0),
            )
        };
        let now = self.core.clock().current_time_millis();
        let timestamp = now.max(last_timestamp.saturating_add(1));
        let signed =
            bramble_bdf::to_vec(&Value::List(vec![
                Value::Raw(blog_id.as_bytes().to_vec()),
                Value::Int(i64::try_from(timestamp).map_err(|_| {
                    BriarError::InvalidArgument("timestamp does not fit BDF".into())
                })?),
                Value::String(text.to_owned()),
            ]));
        let keypair = SignatureKeyPair::from_seed(&seed);
        let signature = self
            .core
            .crypto()
            .sign(BLOG_POST_SIGNING_LABEL, &signed, &keypair)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let body = bramble_bdf::to_vec(&Value::List(vec![
            Value::Int(BLOG_POST_TYPE),
            Value::String(text.to_owned()),
            Value::Raw(signature.as_bytes().to_vec()),
        ]));

        let post = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state.blogs.get_mut(&blog_id).ok_or(BriarError::NotFound)?;
            let sync_message = self
                .core
                .messages()
                .create_message(&blog_id, timestamp, &body)
                .map_err(map_sync)?;
            let post = BlogPost {
                id: *sync_message.id(),
                blog_id,
                author,
                timestamp,
                text: text.to_owned(),
                local: true,
                read: true,
            };
            record.posts.push(StoredBlogPost {
                post: post.clone(),
                sync_message,
            });
            post
        };
        self.persist()?;
        self.broadcast(&BriarEvent::BlogPostAdded(post.clone()));
        Ok(post)
    }

    fn blog_posts(&self, blog_id: GroupId) -> Result<Vec<BlogPost>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .blogs
            .get(&blog_id)
            .map(|record| {
                record
                    .posts
                    .iter()
                    .map(|stored| stored.post.clone())
                    .collect()
            })
            .ok_or(BriarError::NotFound)
    }

    fn mark_blog_post_read(
        &self,
        blog_id: GroupId,
        post_id: ApiMessageId,
        read: bool,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state.blogs.get_mut(&blog_id).ok_or(BriarError::NotFound)?;
            let post = record
                .posts
                .iter_mut()
                .find(|stored| stored.post.id == post_id)
                .ok_or(BriarError::NotFound)?;
            post.post.read = read;
        }
        self.persist()?;
        Ok(())
    }

    fn create_blog_comment(
        &self,
        blog_id: GroupId,
        parent_id: ApiMessageId,
        text: &str,
    ) -> Result<BlogComment, BriarError> {
        self.ensure_running()?;
        let text_len = text.len();
        if text_len == 0 || text_len > MAX_BLOG_COMMENT_TEXT_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "blog comment must be 1..={MAX_BLOG_COMMENT_TEXT_LENGTH} UTF-8 bytes"
            )));
        }
        let (author, seed, timestamp) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let record = state.blogs.get(&blog_id).ok_or(BriarError::NotFound)?;
            let parent_exists = record
                .posts
                .iter()
                .any(|stored| stored.post.id == parent_id)
                || record
                    .comments
                    .iter()
                    .any(|stored| stored.comment.id == parent_id);
            if !parent_exists {
                return Err(BriarError::NotFound);
            }
            let timestamp = self.core.clock().current_time_millis();
            (
                state.identity.author().clone(),
                state.identity.local_author().keypair().to_seed_bytes(),
                timestamp,
            )
        };
        let signed =
            bramble_bdf::to_vec(&Value::List(vec![
                Value::Raw(blog_id.as_bytes().to_vec()),
                Value::Int(i64::try_from(timestamp).map_err(|_| {
                    BriarError::InvalidArgument("timestamp does not fit BDF".into())
                })?),
                Value::String(text.to_owned()),
                Value::Raw(parent_id.as_bytes().to_vec()),
                Value::Raw(parent_id.as_bytes().to_vec()),
            ]));
        let keypair = SignatureKeyPair::from_seed(&seed);
        let signature = self
            .core
            .crypto()
            .sign(BLOG_COMMENT_SIGNING_LABEL, &signed, &keypair)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let body = bramble_bdf::to_vec(&Value::List(vec![
            Value::Int(BLOG_COMMENT_TYPE),
            Value::String(text.to_owned()),
            Value::Raw(parent_id.as_bytes().to_vec()),
            Value::Raw(parent_id.as_bytes().to_vec()),
            Value::Raw(signature.as_bytes().to_vec()),
        ]));
        let comment = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state.blogs.get_mut(&blog_id).ok_or(BriarError::NotFound)?;
            let sync_message = self
                .core
                .messages()
                .create_message(&blog_id, timestamp, &body)
                .map_err(map_sync)?;
            let comment = BlogComment {
                id: *sync_message.id(),
                blog_id,
                parent_id,
                author,
                timestamp,
                text: Some(text.to_owned()),
                local: true,
                read: true,
            };
            record.comments.push(StoredBlogComment {
                comment: comment.clone(),
                sync_message,
            });
            comment
        };
        self.persist()?;
        self.broadcast(&BriarEvent::BlogCommentAdded(comment.clone()));
        Ok(comment)
    }

    fn blog_comments(&self, blog_id: GroupId) -> Result<Vec<BlogComment>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .blogs
            .get(&blog_id)
            .map(|record| {
                record
                    .comments
                    .iter()
                    .map(|stored| stored.comment.clone())
                    .collect()
            })
            .ok_or(BriarError::NotFound)
    }

    fn mark_blog_comment_read(
        &self,
        blog_id: GroupId,
        comment_id: ApiMessageId,
        read: bool,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state.blogs.get_mut(&blog_id).ok_or(BriarError::NotFound)?;
            let comment = record
                .comments
                .iter_mut()
                .find(|stored| stored.comment.id == comment_id)
                .ok_or(BriarError::NotFound)?;
            comment.comment.read = read;
        }
        self.persist()?;
        Ok(())
    }

    fn create_forum(&self, name: &str) -> Result<Forum, BriarError> {
        self.ensure_running()?;
        if name.is_empty() || name.len() > MAX_FORUM_NAME_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "forum name must be 1..={MAX_FORUM_NAME_LENGTH} UTF-8 bytes"
            )));
        }
        let mut salt = [0u8; FORUM_SALT_LENGTH];
        self.core
            .random()
            .fill_bytes(&mut salt)
            .map_err(|_| BriarError::Internal("secure random failed".into()))?;
        let descriptor = bramble_bdf::to_vec(&Value::List(vec![
            Value::String(name.to_owned()),
            Value::Raw(salt.to_vec()),
        ]));
        let client_id = ClientId::new(FORUM_CLIENT_ID)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let group = self
            .core
            .groups()
            .create_group(&client_id, FORUM_MAJOR_VERSION, &descriptor)
            .map_err(map_sync)?;
        let forum = Forum {
            id: *group.id(),
            name: name.to_owned(),
            salt: salt.to_vec(),
        };
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            state.forums.insert(
                forum.id,
                ForumRecord {
                    forum: forum.clone(),
                    posts: Vec::new(),
                },
            );
        }
        self.persist()?;
        self.broadcast(&BriarEvent::ForumCreated(forum.clone()));
        Ok(forum)
    }

    fn forums(&self) -> Result<Vec<Forum>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .forums
            .values()
            .map(|record| record.forum.clone())
            .collect())
    }

    fn forum(&self, forum_id: GroupId) -> Result<Forum, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .forums
            .get(&forum_id)
            .map(|record| record.forum.clone())
            .ok_or(BriarError::NotFound)
    }

    fn remove_forum(&self, forum_id: GroupId) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if state.forums.remove(&forum_id).is_none() {
                return Err(BriarError::NotFound);
            }
        }
        self.persist()?;
        Ok(())
    }

    fn create_forum_post(
        &self,
        forum_id: GroupId,
        text: &str,
        parent: Option<ApiMessageId>,
    ) -> Result<ForumPost, BriarError> {
        self.ensure_running()?;
        if text.len() > MAX_FORUM_POST_TEXT_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "forum post exceeds {MAX_FORUM_POST_TEXT_LENGTH} UTF-8 bytes"
            )));
        }
        let (author, seed, last_timestamp, parent) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let record = state.forums.get(&forum_id).ok_or(BriarError::NotFound)?;
            if let Some(parent) = parent {
                if !record.posts.iter().any(|stored| stored.post.id == parent) {
                    return Err(BriarError::NotFound);
                }
            }
            (
                state.identity.author().clone(),
                state.identity.local_author().keypair().to_seed_bytes(),
                record
                    .posts
                    .last()
                    .map(|stored| stored.post.timestamp)
                    .unwrap_or(0),
                parent,
            )
        };
        let now = self.core.clock().current_time_millis();
        let timestamp = now.max(last_timestamp.saturating_add(1));
        let parent_value = parent
            .map(|parent| Value::Raw(parent.as_bytes().to_vec()))
            .unwrap_or(Value::Null);
        let author_value = author_to_value(&author);
        let signed =
            bramble_bdf::to_vec(&Value::List(vec![
                Value::Raw(forum_id.as_bytes().to_vec()),
                Value::Int(i64::try_from(timestamp).map_err(|_| {
                    BriarError::InvalidArgument("timestamp does not fit BDF".into())
                })?),
                parent_value.clone(),
                author_value.clone(),
                Value::String(text.to_owned()),
            ]));
        let keypair = SignatureKeyPair::from_seed(&seed);
        let signature = self
            .core
            .crypto()
            .sign(FORUM_POST_SIGNING_LABEL, &signed, &keypair)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let body = bramble_bdf::to_vec(&Value::List(vec![
            parent_value,
            author_value,
            Value::String(text.to_owned()),
            Value::Raw(signature.as_bytes().to_vec()),
        ]));

        let post = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .forums
                .get_mut(&forum_id)
                .ok_or(BriarError::NotFound)?;
            let sync_message = self
                .core
                .messages()
                .create_message(&forum_id, timestamp, &body)
                .map_err(map_sync)?;
            let post = ForumPost {
                id: *sync_message.id(),
                forum_id,
                author,
                timestamp,
                text: text.to_owned(),
                parent,
                local: true,
                read: true,
            };
            record.posts.push(StoredForumPost {
                post: post.clone(),
                sync_message,
            });
            post
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ForumPostAdded(post.clone()));
        Ok(post)
    }

    fn forum_posts(&self, forum_id: GroupId) -> Result<Vec<ForumPost>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .forums
            .get(&forum_id)
            .map(|record| {
                record
                    .posts
                    .iter()
                    .map(|stored| stored.post.clone())
                    .collect()
            })
            .ok_or(BriarError::NotFound)
    }

    fn mark_forum_post_read(
        &self,
        forum_id: GroupId,
        post_id: ApiMessageId,
        read: bool,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .forums
                .get_mut(&forum_id)
                .ok_or(BriarError::NotFound)?;
            let post = record
                .posts
                .iter_mut()
                .find(|stored| stored.post.id == post_id)
                .ok_or(BriarError::NotFound)?;
            post.post.read = read;
        }
        self.persist()?;
        Ok(())
    }

    fn set_avatar(&self, content_type: &str, data: &[u8]) -> Result<Avatar, BriarError> {
        self.ensure_running()?;
        if content_type.is_empty() || content_type.len() > MAX_AVATAR_CONTENT_TYPE_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "avatar content type must be 1..={MAX_AVATAR_CONTENT_TYPE_LENGTH} UTF-8 bytes"
            )));
        }
        if data.is_empty() || data.len() > MAX_AVATAR_SIZE {
            return Err(BriarError::InvalidArgument(format!(
                "avatar must be 1..={MAX_AVATAR_SIZE} bytes"
            )));
        }
        let avatar = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let author_id = *state.identity.author().id();
            let version = self.core.clock().current_time_millis().max(
                state
                    .avatars
                    .get(&author_id)
                    .map(|avatar| avatar.version.saturating_add(1))
                    .unwrap_or(0),
            );
            let descriptor = bramble_bdf::to_vec(&Value::List(vec![
                Value::Int(AVATAR_UPDATE_TYPE),
                Value::Int(i64::try_from(version).map_err(|_| {
                    BriarError::InvalidArgument("avatar version does not fit BDF".into())
                })?),
                Value::String(content_type.to_owned()),
            ]));
            let mut body = descriptor;
            body.extend_from_slice(data);
            if body.len() > bramble_sync::MAX_MESSAGE_BODY_LENGTH {
                return Err(BriarError::InvalidArgument(format!(
                    "avatar exceeds {} byte sync message body",
                    bramble_sync::MAX_MESSAGE_BODY_LENGTH
                )));
            }
            let group_id = avatar_group_id(&self.core, author_id)?;
            let sync_message = self
                .core
                .messages()
                .create_message(&group_id, version, &body)
                .map_err(map_sync)?;
            let avatar = Avatar {
                author_id,
                content_type: content_type.to_owned(),
                data: data.to_vec(),
                version,
            };
            state.avatars.insert(author_id, avatar.clone());
            state.avatar_messages.insert(author_id, sync_message);
            avatar
        };
        self.persist()?;
        self.broadcast(&BriarEvent::AvatarUpdated(avatar.clone()));
        Ok(avatar)
    }

    fn avatar(&self, author_id: AuthorId) -> Result<Option<Avatar>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state.avatars.get(&author_id).cloned())
    }

    fn delete_avatar(&self) -> Result<(), BriarError> {
        self.ensure_running()?;
        let removed = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let author_id = *state.identity.author().id();
            let removed = state.avatars.remove(&author_id).is_some();
            state.avatar_messages.remove(&author_id);
            removed
        };
        if removed {
            self.persist()?;
        }
        Ok(())
    }

    fn add_feed(&self, url: &str, title: &str) -> Result<Feed, BriarError> {
        self.ensure_running()?;
        validate_feed_fields(url, title)?;
        let feed = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let id = FeedId::new(state.next_feed_id);
            state.next_feed_id = state
                .next_feed_id
                .checked_add(1)
                .ok_or_else(|| BriarError::Internal("feed ID space exhausted".into()))?;
            let identity_seed = state.identity.local_author().keypair().to_seed_bytes();
            let mut seed_input = Vec::with_capacity(identity_seed.len() + 8);
            seed_input.extend_from_slice(&identity_seed);
            seed_input.extend_from_slice(&id.get().to_le_bytes());
            let seed = bramble_crypto::hash("briar-core/feed-author", &[&seed_input])
                .map_err(|error| BriarError::Internal(error.to_string()))?;
            let keypair = SignatureKeyPair::from_seed(&seed);
            let author_name = truncate_author_name(title);
            let author = self
                .core
                .authors()
                .create_author(&author_name, *keypair.public_key())
                .map_err(map_identity)?;
            let descriptor = bramble_bdf::to_vec(&Value::List(vec![
                author_to_value(&author),
                Value::Bool(true),
            ]));
            let client_id = ClientId::new(BLOG_CLIENT_ID)
                .map_err(|error| BriarError::Internal(error.to_string()))?;
            let group = self
                .core
                .groups()
                .create_group(&client_id, BLOG_MAJOR_VERSION, &descriptor)
                .map_err(map_sync)?;
            let blog_id = *group.id();
            let feed = Feed {
                id,
                url: url.to_owned(),
                title: title.to_owned(),
                blog_id,
            };
            state.blogs.insert(
                blog_id,
                BlogRecord {
                    blog: Blog {
                        id: blog_id,
                        author: author.clone(),
                        rss_feed: true,
                    },
                    posts: Vec::new(),
                    comments: Vec::new(),
                },
            );
            state.feeds.insert(
                id,
                FeedRecord {
                    feed: feed.clone(),
                    author,
                    seed,
                    entries: Vec::new(),
                },
            );
            feed
        };
        self.persist()?;
        self.broadcast(&BriarEvent::FeedUpdated(feed.clone()));
        Ok(feed)
    }

    fn feeds(&self) -> Result<Vec<Feed>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .feeds
            .values()
            .map(|record| record.feed.clone())
            .collect())
    }

    fn remove_feed(&self, feed_id: FeedId) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state.feeds.remove(&feed_id).ok_or(BriarError::NotFound)?;
            state.blogs.remove(&record.feed.blog_id);
        }
        self.persist()?;
        Ok(())
    }

    fn refresh_feed(&self, feed_id: FeedId, document: &str) -> Result<Vec<FeedEntry>, BriarError> {
        self.ensure_running()?;
        let entries = crate::feed::parse_feed(feed_id, document)?;
        let old_ids: BTreeSet<String> = {
            let state = self.state.read().expect("briar state lock poisoned");
            state
                .feeds
                .get(&feed_id)
                .ok_or(BriarError::NotFound)?
                .entries
                .iter()
                .map(|entry| entry.id.clone())
                .collect()
        };
        let (feed, new_posts) = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state.feeds.get_mut(&feed_id).ok_or(BriarError::NotFound)?;
            record.entries = entries.clone();
            let feed = record.feed.clone();
            let author = record.author.clone();
            let seed = record.seed;
            let blog_id = feed.blog_id;
            let blog = state.blogs.get_mut(&blog_id).ok_or(BriarError::NotFound)?;
            let keypair = SignatureKeyPair::from_seed(&seed);
            let mut timestamp = self.core.clock().current_time_millis().max(
                blog.posts
                    .last()
                    .map(|stored| stored.post.timestamp.saturating_add(1))
                    .unwrap_or(0),
            );
            let mut new_posts = Vec::new();
            for entry in entries.iter().filter(|entry| !old_ids.contains(&entry.id)) {
                let text = feed_entry_html(entry);
                if text.is_empty() || text.len() > MAX_BLOG_POST_TEXT_LENGTH {
                    continue;
                }
                let signed = bramble_bdf::to_vec(&Value::List(vec![
                    Value::Raw(blog_id.as_bytes().to_vec()),
                    Value::Int(i64::try_from(timestamp).map_err(|_| {
                        BriarError::InvalidArgument("timestamp does not fit BDF".into())
                    })?),
                    Value::String(text.clone()),
                ]));
                let signature = self
                    .core
                    .crypto()
                    .sign(BLOG_POST_SIGNING_LABEL, &signed, &keypair)
                    .map_err(|error| BriarError::Internal(error.to_string()))?;
                let body = bramble_bdf::to_vec(&Value::List(vec![
                    Value::Int(BLOG_POST_TYPE),
                    Value::String(text.clone()),
                    Value::Raw(signature.as_bytes().to_vec()),
                ]));
                let sync_message = self
                    .core
                    .messages()
                    .create_message(&blog_id, timestamp, &body)
                    .map_err(map_sync)?;
                let post = BlogPost {
                    id: *sync_message.id(),
                    blog_id,
                    author: author.clone(),
                    timestamp,
                    text,
                    local: true,
                    read: true,
                };
                blog.posts.push(StoredBlogPost {
                    post: post.clone(),
                    sync_message,
                });
                new_posts.push(post);
                timestamp = timestamp.saturating_add(1);
            }
            (feed, new_posts)
        };
        self.persist()?;
        self.broadcast(&BriarEvent::FeedUpdated(feed));
        for post in new_posts {
            self.broadcast(&BriarEvent::BlogPostAdded(post));
        }
        Ok(entries)
    }

    fn feed_entries(&self, feed_id: FeedId) -> Result<Vec<FeedEntry>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .feeds
            .get(&feed_id)
            .map(|record| record.entries.clone())
            .ok_or(BriarError::NotFound)
    }

    fn create_private_group(
        &self,
        name: &str,
        member_ids: &[AuthorId],
    ) -> Result<PrivateGroup, BriarError> {
        self.ensure_running()?;
        if name.is_empty() || name.len() > MAX_PRIVATE_GROUP_NAME_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "private group name must be 1..={MAX_PRIVATE_GROUP_NAME_LENGTH} UTF-8 bytes"
            )));
        }
        let mut salt = [0u8; PRIVATE_GROUP_SALT_LENGTH];
        self.core
            .random()
            .fill_bytes(&mut salt)
            .map_err(|_| BriarError::Internal("secure random failed".into()))?;
        let (creator, descriptor) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let creator = state.identity.author().clone();
            let descriptor = bramble_bdf::to_vec(&Value::List(vec![
                author_to_value(&creator),
                Value::String(name.to_owned()),
                Value::Raw(salt.to_vec()),
            ]));
            (creator, descriptor)
        };
        let client_id = ClientId::new(PRIVATE_GROUP_CLIENT_ID)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let group = self
            .core
            .groups()
            .create_group(&client_id, PRIVATE_GROUP_MAJOR_VERSION, &descriptor)
            .map_err(map_sync)?;
        let mut members = BTreeSet::new();
        members.insert(*creator.id());
        members.extend(member_ids.iter().copied());
        let group_dto = PrivateGroup {
            id: *group.id(),
            name: name.to_owned(),
            salt: salt.to_vec(),
            creator,
            members: members.into_iter().collect(),
        };
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            state.private_groups.insert(
                group_dto.id,
                PrivateGroupRecord {
                    group: group_dto.clone(),
                    messages: Vec::new(),
                    joins: Vec::new(),
                },
            );
        }
        self.persist()?;
        self.broadcast(&BriarEvent::PrivateGroupCreated(group_dto.clone()));
        Ok(group_dto)
    }

    fn private_groups(&self) -> Result<Vec<PrivateGroup>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .private_groups
            .values()
            .map(|record| record.group.clone())
            .collect())
    }

    fn private_group(&self, group_id: GroupId) -> Result<PrivateGroup, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .private_groups
            .get(&group_id)
            .map(|record| record.group.clone())
            .ok_or(BriarError::NotFound)
    }

    fn remove_private_group(&self, group_id: GroupId) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if state.private_groups.remove(&group_id).is_none() {
                return Err(BriarError::NotFound);
            }
        }
        self.persist()?;
        Ok(())
    }

    fn add_private_group_member(
        &self,
        group_id: GroupId,
        member_id: AuthorId,
    ) -> Result<PrivateGroup, BriarError> {
        self.ensure_running()?;
        let group = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .private_groups
                .get_mut(&group_id)
                .ok_or(BriarError::NotFound)?;
            let mut members: BTreeSet<AuthorId> = record.group.members.iter().copied().collect();
            members.insert(member_id);
            record.group.members = members.into_iter().collect();
            record.group.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::PrivateGroupUpdated(group.clone()));
        Ok(group)
    }

    fn remove_private_group_member(
        &self,
        group_id: GroupId,
        member_id: AuthorId,
    ) -> Result<PrivateGroup, BriarError> {
        self.ensure_running()?;
        let group = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .private_groups
                .get_mut(&group_id)
                .ok_or(BriarError::NotFound)?;
            let creator_id = *record.group.creator.id();
            if member_id == creator_id {
                return Err(BriarError::InvalidArgument(
                    "the private group creator cannot be removed".into(),
                ));
            }
            let mut members: BTreeSet<AuthorId> = record.group.members.iter().copied().collect();
            members.remove(&member_id);
            record.group.members = members.into_iter().collect();
            record.group.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::PrivateGroupUpdated(group.clone()));
        Ok(group)
    }

    fn send_private_group_message(
        &self,
        group_id: GroupId,
        text: &str,
        parent: Option<ApiMessageId>,
    ) -> Result<PrivateGroupMessage, BriarError> {
        self.ensure_running()?;
        if text.len() > MAX_PRIVATE_GROUP_POST_TEXT_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "private group message exceeds {MAX_PRIVATE_GROUP_POST_TEXT_LENGTH} UTF-8 bytes"
            )));
        }
        let (author, seed, timestamp, previous) = {
            let state = self.state.read().expect("briar state lock poisoned");
            let record = state
                .private_groups
                .get(&group_id)
                .ok_or(BriarError::NotFound)?;
            if let Some(parent) = parent {
                if !record
                    .messages
                    .iter()
                    .any(|stored| stored.message.id == parent)
                {
                    return Err(BriarError::NotFound);
                }
            }
            let now = self.core.clock().current_time_millis();
            let last = record.messages.last();
            (
                state.identity.author().clone(),
                state.identity.local_author().keypair().to_seed_bytes(),
                now.max(
                    last.map(|stored| stored.message.timestamp)
                        .unwrap_or(0)
                        .saturating_add(1),
                ),
                last.map(|stored| stored.message.id),
            )
        };
        let author_value = author_to_value(&author);
        let parent_value = parent
            .map(|parent| Value::Raw(parent.as_bytes().to_vec()))
            .unwrap_or(Value::Null);
        let previous_value = previous
            .map(|previous| Value::Raw(previous.as_bytes().to_vec()))
            .unwrap_or(Value::Null);
        let signed =
            bramble_bdf::to_vec(&Value::List(vec![
                Value::Raw(group_id.as_bytes().to_vec()),
                Value::Int(i64::try_from(timestamp).map_err(|_| {
                    BriarError::InvalidArgument("timestamp does not fit BDF".into())
                })?),
                author_value.clone(),
                parent_value.clone(),
                previous_value.clone(),
                Value::String(text.to_owned()),
            ]));
        let keypair = SignatureKeyPair::from_seed(&seed);
        let signature = self
            .core
            .crypto()
            .sign(PRIVATE_GROUP_POST_SIGNING_LABEL, &signed, &keypair)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let body = bramble_bdf::to_vec(&Value::List(vec![
            Value::Int(PRIVATE_GROUP_POST_TYPE),
            author_value,
            parent_value,
            previous_value,
            Value::String(text.to_owned()),
            Value::Raw(signature.as_bytes().to_vec()),
        ]));
        let message = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .private_groups
                .get_mut(&group_id)
                .ok_or(BriarError::NotFound)?;
            let sync_message = self
                .core
                .messages()
                .create_message(&group_id, timestamp, &body)
                .map_err(map_sync)?;
            let message = PrivateGroupMessage {
                id: *sync_message.id(),
                group_id,
                author,
                timestamp,
                text: text.to_owned(),
                parent,
                local: true,
            };
            record.messages.push(StoredPrivateGroupMessage {
                message: message.clone(),
                sync_message,
            });
            message
        };
        self.persist()?;
        self.broadcast(&BriarEvent::PrivateGroupMessageAdded(message.clone()));
        Ok(message)
    }

    fn private_group_messages(
        &self,
        group_id: GroupId,
    ) -> Result<Vec<PrivateGroupMessage>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .private_groups
            .get(&group_id)
            .map(|record| {
                record
                    .messages
                    .iter()
                    .map(|stored| stored.message.clone())
                    .collect()
            })
            .ok_or(BriarError::NotFound)
    }

    fn create_introduction(
        &self,
        first: AuthorId,
        second: AuthorId,
        message: &str,
    ) -> Result<Introduction, BriarError> {
        self.ensure_running()?;
        if message.len() > MAX_INTRODUCTION_MESSAGE_LENGTH {
            return Err(BriarError::InvalidArgument(format!(
                "introduction message exceeds {MAX_INTRODUCTION_MESSAGE_LENGTH} UTF-8 bytes"
            )));
        }
        if first == second {
            return Err(BriarError::InvalidArgument(
                "cannot introduce a contact to themselves".into(),
            ));
        }
        let introduction = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let first_author = state
                .contacts
                .values()
                .find(|record| record.contact.author.id() == &first)
                .map(|record| record.contact.author.clone());
            let second_author = state
                .contacts
                .values()
                .find(|record| record.contact.author.id() == &second)
                .map(|record| record.contact.author.clone());
            let (Some(first_author), Some(second_author)) = (first_author, second_author) else {
                return Err(BriarError::NotFound);
            };
            let introducer = *state.identity.author().id();
            let id = state.next_introduction_id;
            state.next_introduction_id = state
                .next_introduction_id
                .checked_add(1)
                .ok_or_else(|| BriarError::Internal("introduction ID space exhausted".into()))?;
            let timestamp = self.core.clock().current_time_millis();
            let introduction = Introduction {
                id,
                introducer,
                first,
                second,
                message: message.to_owned(),
                status: IntroductionStatus::Pending,
                timestamp,
            };
            let session_id = intro::session_id(introducer, first, second)?;
            let text = if message.is_empty() {
                None
            } else {
                Some(message.to_owned())
            };
            for (local_id, remote_author) in [
                (first, second_author.clone()),
                (second, first_author.clone()),
            ] {
                let contact_id = state
                    .contacts
                    .values()
                    .find(|record| record.contact.author.id() == &local_id)
                    .map(|record| record.contact.id)
                    .ok_or(BriarError::NotFound)?;
                let group_id = introduction_group_id(&self.core, introducer, local_id)?;
                let body = IntroductionMessage::Request(RequestMessage {
                    previous: None,
                    author: remote_author.clone(),
                    text: text.clone(),
                })
                .encode()?;
                let sync_message = self
                    .core
                    .messages()
                    .create_message(&group_id, timestamp, &body)
                    .map_err(map_sync)?;
                let session = IntroductionSession {
                    session_id,
                    introduction_id: id,
                    role: IntroductionRole::Introducer,
                    state: IntroductionState::AwaitResponse,
                    introducer,
                    local: introducer,
                    remote: local_id,
                    remote_author,
                    contact_id,
                    group_id,
                    local_accept: None,
                    remote_accept: None,
                    ephemeral: None,
                    master_key: None,
                    mac_key: None,
                    local_messages: vec![sync_message],
                    remote_messages: Vec::new(),
                };
                state
                    .introduction_sessions
                    .insert((session_id, contact_id.get()), session);
            }
            state.introductions.insert(id, introduction.clone());
            introduction
        };
        self.persist()?;
        self.broadcast(&BriarEvent::IntroductionCreated(introduction.clone()));
        Ok(introduction)
    }

    fn introductions(&self) -> Result<Vec<Introduction>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state.introductions.values().cloned().collect())
    }

    fn introduction(&self, introduction_id: u64) -> Result<Introduction, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        state
            .introductions
            .get(&introduction_id)
            .cloned()
            .ok_or(BriarError::NotFound)
    }

    fn respond_to_introduction(
        &self,
        introduction_id: u64,
        accept: bool,
    ) -> Result<Introduction, BriarError> {
        self.ensure_running()?;
        let introduction = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let status = state
                .introductions
                .get(&introduction_id)
                .ok_or(BriarError::NotFound)?
                .status;
            if status != IntroductionStatus::Pending {
                return Err(BriarError::Conflict(
                    "introduction has already been answered".into(),
                ));
            }
            let session_key = state
                .introduction_sessions
                .iter()
                .find(|(_, session)| {
                    session.introduction_id == introduction_id
                        && session.role == IntroductionRole::Introducee
                        && session.state == IntroductionState::AwaitResponse
                })
                .map(|(key, _)| *key);
            if let Some(key) = session_key {
                let seed = state.identity.local_author().keypair().to_seed_bytes();
                let session = state
                    .introduction_sessions
                    .get_mut(&key)
                    .ok_or(BriarError::NotFound)?;
                let timestamp = self.core.clock().current_time_millis();
                if accept {
                    let keypair = AgreementKeyPair::generate()
                        .map_err(|error| BriarError::Internal(error.to_string()))?;
                    let mut properties = BTreeMap::new();
                    properties.insert("tcp".to_owned(), Value::Dictionary(BTreeMap::new()));
                    let info = AcceptInfo {
                        ephemeral_public: *keypair.public_key(),
                        accept_timestamp: timestamp,
                        transport_properties: properties,
                    };
                    let body = IntroductionMessage::Accept(AcceptMessage {
                        session_id: session.session_id,
                        previous: None,
                        info: info.clone(),
                    })
                    .encode()?;
                    let message = self
                        .core
                        .messages()
                        .create_message(&session.group_id, timestamp, &body)
                        .map_err(map_sync)?;
                    session.local_messages.push(message);
                    session.local_accept = Some(info);
                    session.ephemeral = Some(keypair);
                    session.state = IntroductionState::AwaitAccept;
                    if session.remote_accept.is_some() {
                        self.send_introduction_auth(session, &seed, timestamp)?;
                    }
                } else {
                    let body = IntroductionMessage::Decline(DeclineMessage {
                        session_id: session.session_id,
                        previous: None,
                    })
                    .encode()?;
                    let message = self
                        .core
                        .messages()
                        .create_message(&session.group_id, timestamp, &body)
                        .map_err(map_sync)?;
                    session.local_messages.push(message);
                    session.state = IntroductionState::Declined;
                }
            }
            let introduction = state
                .introductions
                .get_mut(&introduction_id)
                .ok_or(BriarError::NotFound)?;
            introduction.status = if accept {
                if session_key.is_some() {
                    IntroductionStatus::Pending
                } else {
                    IntroductionStatus::Accepted
                }
            } else {
                IntroductionStatus::Declined
            };
            introduction.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::IntroductionUpdated(introduction.clone()));
        Ok(introduction)
    }

    fn remove_introduction(&self, introduction_id: u64) -> Result<(), BriarError> {
        self.ensure_running()?;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if state.introductions.remove(&introduction_id).is_none() {
                return Err(BriarError::NotFound);
            }
        }
        self.persist()?;
        Ok(())
    }

    fn share_with_contact(
        &self,
        contact_id: ContactId,
        target: ShareTarget,
    ) -> Result<Share, BriarError> {
        self.ensure_running()?;
        let share = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if !state.contacts.contains_key(&contact_id.get()) {
                return Err(BriarError::NotFound);
            }
            let group_id = target.group_id();
            let descriptor = sharing_descriptor_for_target(&state, target)?;
            let kind = sharing_kind(target);
            let local_author = *state.identity.author().id();
            let remote_author = *state
                .contacts
                .get(&contact_id.get())
                .ok_or(BriarError::NotFound)?
                .contact
                .author
                .id();
            let sharing_group =
                contact_sharing_group(&self.core, local_author, remote_author, kind)?;
            let key = (share_target_kind(target), group_id, contact_id);
            if state.shares.contains_key(&key) {
                return Err(BriarError::Conflict(
                    "target is already shared with this contact".into(),
                ));
            }
            let timestamp = self.core.clock().current_time_millis();
            let previous = state.contacts.get(&contact_id.get()).and_then(|record| {
                record
                    .sharing_messages
                    .iter()
                    .rev()
                    .find(|message| message.group_id() == &sharing_group)
                    .map(|message| *message.id())
            });
            let body = if kind == SharingKind::PrivateGroup {
                let group = state
                    .private_groups
                    .get(&group_id)
                    .ok_or(BriarError::NotFound)?;
                let seed = state.identity.local_author().keypair().to_seed_bytes();
                private_group_invite_body(&PrivateGroupInviteParams {
                    creator: &group.group.creator,
                    name: &group.group.name,
                    salt: &group.group.salt,
                    contact_group: sharing_group,
                    private_group: group_id,
                    timestamp,
                    creator_keypair: &SignatureKeyPair::from_seed(&seed),
                    crypto: self.core.crypto().as_ref(),
                })?
            } else {
                sharing_invite_body(&descriptor, previous)?
            };
            let sync_message = self
                .core
                .messages()
                .create_message(&sharing_group, timestamp, &body)
                .map_err(map_sync)?;
            let record = state
                .contacts
                .get_mut(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            record.sharing_messages.push(sync_message);
            let share = Share {
                target,
                contact_id,
                timestamp,
            };
            state.shares.insert(key, share);
            state
                .sharing_states
                .insert(key, SharingState::RemoteInvited);
            share
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ShareAdded(share));
        Ok(share)
    }

    fn shares(&self) -> Result<Vec<Share>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state.shares.values().copied().collect())
    }

    fn shares_for_contact(&self, contact_id: ContactId) -> Result<Vec<Share>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .shares
            .values()
            .filter(|share| share.contact_id == contact_id)
            .copied()
            .collect())
    }

    fn remove_share(&self, contact_id: ContactId, target: ShareTarget) -> Result<(), BriarError> {
        self.ensure_running()?;
        let share = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let key = (share_target_kind(target), target.group_id(), contact_id);
            let share = state.shares.remove(&key).ok_or(BriarError::NotFound)?;
            state.sharing_states.remove(&key);
            share
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ShareRemoved(share));
        Ok(())
    }

    fn sharing_state(
        &self,
        contact_id: ContactId,
        target: ShareTarget,
    ) -> Result<SharingState, BriarError> {
        self.ensure_running()?;
        let key = (share_target_kind(target), target.group_id(), contact_id);
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state
            .sharing_states
            .get(&key)
            .copied()
            .unwrap_or(SharingState::Start))
    }

    fn sharing_invitations(&self) -> Result<Vec<SharingInvitation>, BriarError> {
        self.ensure_running()?;
        let state = self.state.read().expect("briar state lock poisoned");
        Ok(state.sharing_invitations.values().cloned().collect())
    }

    fn respond_to_sharing_invitation(
        &self,
        invitation_id: ApiMessageId,
        accept: bool,
    ) -> Result<SharingInvitation, BriarError> {
        self.ensure_running()?;
        let invitation = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let invitation = state
                .sharing_invitations
                .get(&invitation_id)
                .ok_or(BriarError::NotFound)?
                .clone();
            if invitation.status != SharingInvitationStatus::Pending {
                return Err(BriarError::Conflict(
                    "sharing invitation has already been answered".into(),
                ));
            }
            let timestamp = self.core.clock().current_time_millis();
            let kind = sharing_kind(invitation.descriptor.target);
            let local_author = *state.identity.author().id();
            let remote_author = *state
                .contacts
                .get(&invitation.contact_id.get())
                .ok_or(BriarError::NotFound)?
                .contact
                .author
                .id();
            let sharing_group =
                contact_sharing_group(&self.core, local_author, remote_author, kind)?;
            let previous = state
                .contacts
                .get(&invitation.contact_id.get())
                .and_then(|record| {
                    record
                        .sharing_messages
                        .iter()
                        .rev()
                        .find(|message| message.group_id() == &sharing_group)
                        .map(|message| *message.id())
                });
            let body =
                sharing_response_body(accept, invitation.descriptor.target.group_id(), previous)?;
            let sync_message = self
                .core
                .messages()
                .create_message(&sharing_group, timestamp, &body)
                .map_err(map_sync)?;
            let record = state
                .contacts
                .get_mut(&invitation.contact_id.get())
                .ok_or(BriarError::NotFound)?;
            record.sharing_messages.push(sync_message);
            let mut updated = invitation;
            updated.status = if accept {
                SharingInvitationStatus::Accepted
            } else {
                SharingInvitationStatus::Declined
            };
            state
                .sharing_invitations
                .insert(invitation_id, updated.clone());
            if accept {
                ensure_shared_group(&mut state, &updated.descriptor)?;
                let key = (
                    share_target_kind(updated.descriptor.target),
                    updated.descriptor.target.group_id(),
                    updated.contact_id,
                );
                state.shares.entry(key).or_insert(Share {
                    target: updated.descriptor.target,
                    contact_id: updated.contact_id,
                    timestamp,
                });
                state.sharing_states.insert(key, SharingState::Sharing);
                if let ShareTarget::PrivateGroup(group_id) = updated.descriptor.target {
                    let creator_signature = updated.creator_signature.clone().ok_or_else(|| {
                        BriarError::InvalidArgument(
                            "private group invitation is missing the creator signature".into(),
                        )
                    })?;
                    let (author, seed) = {
                        let identity = &state.identity;
                        (
                            identity.author().clone(),
                            identity.local_author().keypair().to_seed_bytes(),
                        )
                    };
                    let member_value = author_to_value(&author);
                    let invite_value = Value::List(vec![
                        Value::Int(i64::try_from(updated.invite_timestamp).map_err(|_| {
                            BriarError::InvalidArgument("timestamp does not fit BDF".into())
                        })?),
                        Value::Raw(creator_signature),
                    ]);
                    let signed = bramble_bdf::to_vec(&Value::List(vec![
                        Value::Raw(group_id.as_bytes().to_vec()),
                        Value::Int(i64::try_from(timestamp).map_err(|_| {
                            BriarError::InvalidArgument("timestamp does not fit BDF".into())
                        })?),
                        member_value.clone(),
                        invite_value.clone(),
                    ]));
                    let signature = self
                        .core
                        .crypto()
                        .sign(
                            PRIVATE_GROUP_JOIN_LABEL,
                            &signed,
                            &SignatureKeyPair::from_seed(&seed),
                        )
                        .map_err(|error| BriarError::Internal(error.to_string()))?;
                    let body = bramble_bdf::to_vec(&Value::List(vec![
                        Value::Int(PRIVATE_GROUP_POST_TYPE - 1),
                        member_value,
                        invite_value,
                        Value::Raw(signature.as_bytes().to_vec()),
                    ]));
                    let join_message = self
                        .core
                        .messages()
                        .create_message(&group_id, timestamp, &body)
                        .map_err(map_sync)?;
                    let record = state
                        .private_groups
                        .get_mut(&group_id)
                        .ok_or(BriarError::NotFound)?;
                    record.joins.push(join_message);
                    let author_id = *author.id();
                    if !record.group.members.contains(&author_id) {
                        record.group.members.push(author_id);
                        record.group.members.sort();
                    }
                }
            } else {
                let key = (
                    share_target_kind(updated.descriptor.target),
                    updated.descriptor.target.group_id(),
                    updated.contact_id,
                );
                state.sharing_states.remove(&key);
            }
            updated
        };
        self.persist()?;
        self.broadcast(&BriarEvent::SharingInvitationUpdated(invitation.clone()));
        Ok(invitation)
    }

    fn subscribe(&self, listener: Arc<dyn EventListener>) -> Subscription {
        let (listener_id, state) = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let listener_id = state.next_listener_id;
            state.next_listener_id = state.next_listener_id.saturating_add(1);
            state.listeners.insert(listener_id, listener);
            (listener_id, Arc::clone(&self.state))
        };
        Subscription::new(move || {
            state
                .write()
                .expect("briar state lock poisoned")
                .listeners
                .remove(&listener_id);
        })
    }
}

impl InMemoryBriar {
    /// Returns the local static handshake public key for out-of-band exchange.
    pub fn handshake_public_key(&self) -> AgreementPublicKey {
        let state = self.state.read().expect("briar state lock poisoned");
        *state.identity.handshake_keypair().public_key()
    }

    /// Runs BQP, BHP, and contact exchange over one TCP connection and adds
    /// the authenticated peer as a contact. The BQP payloads and peer static
    /// key are rendezvous inputs supplied by the caller.
    pub fn complete_lan_handshake(
        &self,
        mut stream: TcpStream,
        params: &LanHandshakeParams<'_>,
    ) -> Result<Contact, BriarError> {
        self.complete_handshake(&mut stream, params)
    }

    fn complete_handshake(
        &self,
        stream: &mut TcpStream,
        params: &LanHandshakeParams<'_>,
    ) -> Result<Contact, BriarError> {
        self.ensure_running()?;
        let (local_author, signing_seed, handshake_secret) = {
            let state = self.state.read().expect("briar state lock poisoned");
            (
                state.identity.author().clone(),
                state.identity.local_author().keypair().to_seed_bytes(),
                state.identity.handshake_keypair().secret_key_bytes(),
            )
        };
        let local_handshake_keypair = AgreementKeyPair::from_secret(&handshake_secret);
        let signing_keypair = SignatureKeyPair::from_seed(&signing_seed);
        let keyagreement_crypto: Arc<dyn KeyAgreementCrypto> =
            Arc::new(DefaultKeyAgreementCrypto::new(Arc::new(DefaultCrypto)));

        let _bqp_master = perform_bqp(
            stream,
            keyagreement_crypto.as_ref(),
            params.our_bqp_payload,
            params.their_bqp_payload,
            params.bqp_keypair,
            params.role,
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
        let bhp = perform_bhp(
            stream,
            &local_handshake_keypair,
            params.their_static_public_key,
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
        let reader = stream
            .try_clone()
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let timestamp = self.core.clock().current_time_millis();
        let peer = exchange_contact_info(
            reader,
            stream,
            &ContactExchangeContext {
                crypto: &DefaultCrypto,
                authors: self.core.authors().as_ref(),
                master_key: &bhp.master_key,
                alice: bhp.alice,
                local_author: &local_author,
                local_keypair: &signing_keypair,
                timestamp,
            },
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
        self.add_contact_from_exchange(peer.author, peer.timestamp, None, false)
    }

    /// Connects to a peer's `.onion:port` through Tor's SOCKS5 port and runs
    /// the same BQP -> BHP -> contact exchange used by [`Self::complete_lan_handshake`].
    ///
    /// The platform adapter owns the Tor process and hidden-service lifecycle;
    /// this method only uses its SOCKS endpoint.
    pub fn complete_tor_handshake(
        &self,
        onion: &str,
        port: u16,
        socks: &bramble_tor::Socks5Config,
        params: &LanHandshakeParams<'_>,
    ) -> Result<Contact, BriarError> {
        let mut stream = bramble_tor::socks5_connect(socks, onion, port)
            .map_err(|error| BriarError::Internal(error.to_string()))?;
        let contact = self.complete_handshake(&mut stream, params)?;
        // Tor/SOCKS peers expect a clean FIN after the final exchange. Drain
        // any trailing application bytes before closing so the kernel does not
        // turn close() into a RST that could discard data at the peer.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(100)));
        let mut drain = [0u8; 512];
        while let Ok(read) = stream.read(&mut drain) {
            if read == 0 {
                break;
            }
        }
        Ok(contact)
    }

    /// Adds a contact produced by a successful BQP -> BHP -> contact exchange,
    /// using the agreed timestamp instead of the local receive time.
    pub fn add_contact_from_exchange(
        &self,
        author: Author,
        timestamp: u64,
        alias: Option<String>,
        verified: bool,
    ) -> Result<Contact, BriarError> {
        let contact = self.add_contact(author, alias, verified)?;
        let now = self.core.clock().current_time_millis();
        let added_at = timestamp.min(now);
        let contact = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get_mut(&contact.id.get())
                .ok_or(BriarError::NotFound)?;
            record.contact.added_at = added_at;
            record.contact.clone()
        };
        self.persist()?;
        self.broadcast(&BriarEvent::ContactUpdated(contact.clone()));
        Ok(contact)
    }

    /// Writes the local history for a contact as sync records. This is the
    /// adapter entry point for a future transport session; the caller supplies
    /// the encrypted transport stream.
    pub fn write_sync_stream<W: Write>(
        &self,
        contact_id: ContactId,
        writer: W,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        let messages: Vec<Message> = {
            let state = self.state.read().expect("briar state lock poisoned");
            let record = state
                .contacts
                .get(&contact_id.get())
                .ok_or(BriarError::NotFound)?;
            let mut messages: Vec<Message> = record
                .messages
                .iter()
                .map(|stored| stored.sync_message.clone())
                .collect();
            messages.extend(
                record
                    .attachments
                    .values()
                    .map(|stored| stored.sync_message.clone()),
            );
            messages.extend(record.sharing_messages.iter().cloned());
            let local_author_id = *state.identity.author().id();
            if let Some(avatar_message) = state.avatar_messages.get(&local_author_id) {
                messages.push(avatar_message.clone());
            }
            for session in state.introduction_sessions.values() {
                if session.contact_id == contact_id {
                    messages.extend(session.local_messages.iter().cloned());
                    messages.extend(session.remote_messages.iter().cloned());
                }
            }
            messages
        };
        let mut writer = SyncRecordWriter::new(writer);
        writer
            .write_versions(&Versions::new(SUPPORTED_VERSIONS.to_vec()))
            .map_err(map_sync)?;
        if !messages.is_empty() {
            let ids = messages.iter().map(|message| *message.id()).collect();
            writer.write_offer(&Offer::new(ids)).map_err(map_sync)?;
            for message in &messages {
                writer.write_message(message).map_err(map_sync)?;
            }
        }
        writer.flush().map_err(map_sync)
    }

    /// Reads sync records from a transport stream, importing messages for
    /// known contacts and emitting `ConversationMessageAdded` events.
    pub fn read_sync_stream<R: Read>(
        &self,
        reader: R,
    ) -> Result<Vec<ConversationMessage>, BriarError> {
        self.ensure_running()?;
        let mut reader = SyncRecordReader::new(reader);
        let mut imported = Vec::new();
        loop {
            if reader.eof().map_err(map_sync)? {
                break;
            }
            if reader.has_versions().map_err(map_sync)? {
                reader.read_versions().map_err(map_sync)?;
            } else if reader.has_offer().map_err(map_sync)? {
                reader.read_offer().map_err(map_sync)?;
            } else if reader.has_message().map_err(map_sync)? {
                let message = reader.read_message().map_err(map_sync)?;
                if let Some(dto) = self.import_sync_message(message)? {
                    imported.push(dto);
                }
            } else {
                return Err(BriarError::Unsupported(
                    "unexpected record in simplex sync stream".into(),
                ));
            }
        }
        Ok(imported)
    }

    fn import_sync_message(
        &self,
        message: Message,
    ) -> Result<Option<ConversationMessage>, BriarError> {
        let introduction_contact = {
            let state = self.state.read().expect("briar state lock poisoned");
            introduction_contact_for_group(&self.core, &state, *message.group_id())?
        };
        if let Some(contact_id) = introduction_contact {
            return self.import_introduction_message(contact_id, message);
        }
        let avatar_author = {
            let state = self.state.read().expect("briar state lock poisoned");
            avatar_author_for_group(&self.core, &state, *message.group_id())?
        };
        if let Some(author_id) = avatar_author {
            return self.import_avatar_message(message, author_id);
        }
        if let Some((contact_id, kind)) = self.sharing_group_info(*message.group_id())? {
            return self.import_sharing_message(message, contact_id, kind);
        }
        let decoded = decode_message_body(message.body())?;
        let imported = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let contact_id = state
                .contacts
                .iter()
                .find(|(_, record)| record.group == *message.group_id())
                .map(|(id, _)| *id)
                .ok_or(BriarError::NotFound)?;
            let record = state
                .contacts
                .get_mut(&contact_id)
                .ok_or(BriarError::NotFound)?;
            let contact = ContactId::new(contact_id);
            match decoded {
                DecodedBody::Attachment {
                    content_type,
                    descriptor_length,
                } => {
                    if record.attachments.contains_key(message.id()) {
                        return Ok(None);
                    }
                    record.attachments.insert(
                        *message.id(),
                        StoredAttachment {
                            header: AttachmentHeader {
                                message_id: *message.id(),
                                content_type,
                            },
                            contact_id: contact,
                            timestamp: message.timestamp(),
                            descriptor_length,
                            sync_message: message,
                        },
                    );
                    None
                }
                DecodedBody::Message { text, attachments } => {
                    if record
                        .messages
                        .iter()
                        .any(|stored| stored.message.id == *message.id())
                    {
                        return Ok(None);
                    }
                    let dto = ConversationMessage {
                        id: *message.id(),
                        contact_id: contact,
                        group_id: *message.group_id(),
                        timestamp: message.timestamp(),
                        local: false,
                        read: false,
                        text,
                        attachments,
                    };
                    record.messages.push(StoredMessage {
                        message: dto.clone(),
                        sync_message: message,
                    });
                    record
                        .messages
                        .sort_by_key(|stored| stored.message.timestamp);
                    Some(dto)
                }
            }
        };
        self.persist()?;
        if let Some(imported) = &imported {
            self.broadcast(&BriarEvent::ConversationMessageAdded(imported.clone()));
        }
        Ok(imported)
    }

    fn import_introduction_message(
        &self,
        contact_id: ContactId,
        message: Message,
    ) -> Result<Option<ConversationMessage>, BriarError> {
        let decoded = IntroductionMessage::decode(message.body())?;
        let mut completed_author: Option<Author> = None;
        let mut created: Option<Introduction> = None;
        let mut updated: Option<Introduction> = None;
        let mut failed: Option<BriarError> = None;
        {
            let mut state = self.state.write().expect("briar state lock poisoned");
            let local_id = *state.identity.author().id();
            let seed = state.identity.local_author().keypair().to_seed_bytes();
            let contact_author = state
                .contacts
                .get(&contact_id.get())
                .ok_or(BriarError::NotFound)?
                .contact
                .author
                .clone();
            match decoded {
                IntroductionMessage::Request(request) => {
                    let introducer = *contact_author.id();
                    let remote = *request.author.id();
                    if remote == local_id {
                        return Err(BriarError::InvalidArgument(
                            "introduction names the local author as the other introducee".into(),
                        ));
                    }
                    let session_id = intro::session_id(introducer, local_id, remote)?;
                    let key = (session_id, contact_id.get());
                    if state.introduction_sessions.contains_key(&key) {
                        return Ok(None);
                    }
                    let introduction_id = state.next_introduction_id;
                    state.next_introduction_id =
                        state.next_introduction_id.checked_add(1).ok_or_else(|| {
                            BriarError::Internal("introduction ID space exhausted".into())
                        })?;
                    let introduction = Introduction {
                        id: introduction_id,
                        introducer,
                        first: local_id,
                        second: remote,
                        message: request.text.clone().unwrap_or_default(),
                        status: IntroductionStatus::Pending,
                        timestamp: message.timestamp(),
                    };
                    let session = IntroductionSession {
                        session_id,
                        introduction_id,
                        role: IntroductionRole::Introducee,
                        state: IntroductionState::AwaitResponse,
                        introducer,
                        local: local_id,
                        remote,
                        remote_author: request.author,
                        contact_id,
                        group_id: *message.group_id(),
                        local_accept: None,
                        remote_accept: None,
                        ephemeral: None,
                        master_key: None,
                        mac_key: None,
                        local_messages: Vec::new(),
                        remote_messages: vec![message],
                    };
                    state.introduction_sessions.insert(key, session);
                    state
                        .introductions
                        .insert(introduction_id, introduction.clone());
                    created = Some(introduction);
                }
                IntroductionMessage::Accept(accept) => {
                    let key = (accept.session_id, contact_id.get());
                    let mut session = state
                        .introduction_sessions
                        .remove(&key)
                        .ok_or(BriarError::NotFound)?;
                    match session.role {
                        IntroductionRole::Introducee => {
                            session.remote_accept = Some(accept.info.clone());
                            if session.local_accept.is_some()
                                && matches!(
                                    session.state,
                                    IntroductionState::AwaitAccept
                                        | IntroductionState::AwaitResponse
                                )
                            {
                                let timestamp = self.core.clock().current_time_millis();
                                if let Err(error) =
                                    self.send_introduction_auth(&mut session, &seed, timestamp)
                                {
                                    failed = Some(error);
                                }
                            }
                        }
                        IntroductionRole::Introducer => {
                            let other_key = state
                                .introduction_sessions
                                .iter()
                                .find(|((session_id, contact), _session)| {
                                    *session_id == accept.session_id && *contact != contact_id.get()
                                })
                                .map(|(key, _)| *key)
                                .ok_or(BriarError::NotFound)?;
                            let mut other = state
                                .introduction_sessions
                                .remove(&other_key)
                                .ok_or(BriarError::NotFound)?;
                            let timestamp = self.core.clock().current_time_millis();
                            let body = IntroductionMessage::Accept(AcceptMessage {
                                session_id: accept.session_id,
                                previous: None,
                                info: accept.info.clone(),
                            })
                            .encode()?;
                            let forwarded = self
                                .core
                                .messages()
                                .create_message(&other.group_id, timestamp, &body)
                                .map_err(map_sync)?;
                            other.local_messages.push(forwarded);
                            other.remote_accept = Some(accept.info);
                            other.state = IntroductionState::AwaitAuth;
                            state.introduction_sessions.insert(other_key, other);
                            session.state = IntroductionState::AwaitAuth;
                        }
                    }
                    state.introduction_sessions.insert(key, session);
                }
                IntroductionMessage::Decline(decline) => {
                    let key = (decline.session_id, contact_id.get());
                    let mut session = state
                        .introduction_sessions
                        .remove(&key)
                        .ok_or(BriarError::NotFound)?;
                    session.state = IntroductionState::Declined;
                    if session.role == IntroductionRole::Introducer {
                        if let Some(other_key) = state
                            .introduction_sessions
                            .iter()
                            .find(|((session_id, contact), _)| {
                                *session_id == decline.session_id && *contact != contact_id.get()
                            })
                            .map(|(key, _)| *key)
                        {
                            let mut other = state
                                .introduction_sessions
                                .remove(&other_key)
                                .ok_or(BriarError::NotFound)?;
                            let timestamp = self.core.clock().current_time_millis();
                            let body = IntroductionMessage::Decline(DeclineMessage {
                                session_id: decline.session_id,
                                previous: None,
                            })
                            .encode()?;
                            let forwarded = self
                                .core
                                .messages()
                                .create_message(&other.group_id, timestamp, &body)
                                .map_err(map_sync)?;
                            other.local_messages.push(forwarded);
                            other.state = IntroductionState::Declined;
                            state.introduction_sessions.insert(other_key, other);
                        }
                    }
                    let introduction_id = session.introduction_id;
                    state.introduction_sessions.insert(key, session);
                    if let Some(introduction) = state.introductions.get_mut(&introduction_id) {
                        introduction.status = IntroductionStatus::Declined;
                        updated = Some(introduction.clone());
                    }
                }
                IntroductionMessage::Auth(auth) => {
                    let key = (auth.session_id, contact_id.get());
                    let mut session = state
                        .introduction_sessions
                        .remove(&key)
                        .ok_or(BriarError::NotFound)?;
                    match session.role {
                        IntroductionRole::Introducee => {
                            let verified = self.verify_introduction_auth(&session, &auth);
                            match verified {
                                Ok(true) => {
                                    let timestamp = self.core.clock().current_time_millis();
                                    if let Err(error) =
                                        self.send_introduction_activate(&mut session, timestamp)
                                    {
                                        failed = Some(error);
                                    }
                                }
                                Ok(false) => {
                                    failed = Some(BriarError::InvalidArgument(
                                        "introduction auth is invalid".into(),
                                    ));
                                }
                                Err(error) => failed = Some(error),
                            }
                        }
                        IntroductionRole::Introducer => {
                            if let Some(other_key) = state
                                .introduction_sessions
                                .iter()
                                .find(|((session_id, contact), _)| {
                                    *session_id == auth.session_id && *contact != contact_id.get()
                                })
                                .map(|(key, _)| *key)
                            {
                                let mut other = state
                                    .introduction_sessions
                                    .remove(&other_key)
                                    .ok_or(BriarError::NotFound)?;
                                let timestamp = self.core.clock().current_time_millis();
                                let body = IntroductionMessage::Auth(AuthMessage {
                                    session_id: auth.session_id,
                                    previous: auth.previous,
                                    mac: auth.mac,
                                    signature: auth.signature,
                                })
                                .encode()?;
                                let forwarded = self
                                    .core
                                    .messages()
                                    .create_message(&other.group_id, timestamp, &body)
                                    .map_err(map_sync)?;
                                other.local_messages.push(forwarded);
                                other.state = IntroductionState::AwaitActivate;
                                state.introduction_sessions.insert(other_key, other);
                            }
                            session.state = IntroductionState::AwaitActivate;
                        }
                    }
                    state.introduction_sessions.insert(key, session);
                }
                IntroductionMessage::Activate(activate) => {
                    let key = (activate.session_id, contact_id.get());
                    let mut session = state
                        .introduction_sessions
                        .remove(&key)
                        .ok_or(BriarError::NotFound)?;
                    match session.role {
                        IntroductionRole::Introducee => {
                            let verified = self.verify_introduction_activate(&session, &activate);
                            match verified {
                                Ok(true) => {
                                    session.state = IntroductionState::Complete;
                                    completed_author = Some(session.remote_author.clone());
                                    if let Some(introduction) =
                                        state.introductions.get_mut(&session.introduction_id)
                                    {
                                        introduction.status = IntroductionStatus::Accepted;
                                        updated = Some(introduction.clone());
                                    }
                                }
                                Ok(false) => {
                                    failed = Some(BriarError::InvalidArgument(
                                        "introduction activate MAC is invalid".into(),
                                    ));
                                }
                                Err(error) => failed = Some(error),
                            }
                        }
                        IntroductionRole::Introducer => {
                            if let Some(other_key) = state
                                .introduction_sessions
                                .iter()
                                .find(|((session_id, contact), _)| {
                                    *session_id == activate.session_id
                                        && *contact != contact_id.get()
                                })
                                .map(|(key, _)| *key)
                            {
                                let mut other = state
                                    .introduction_sessions
                                    .remove(&other_key)
                                    .ok_or(BriarError::NotFound)?;
                                let timestamp = self.core.clock().current_time_millis();
                                let body = IntroductionMessage::Activate(ActivateMessage {
                                    session_id: activate.session_id,
                                    previous: activate.previous,
                                    mac: activate.mac,
                                })
                                .encode()?;
                                let forwarded = self
                                    .core
                                    .messages()
                                    .create_message(&other.group_id, timestamp, &body)
                                    .map_err(map_sync)?;
                                other.local_messages.push(forwarded);
                                other.state = IntroductionState::Complete;
                                state.introduction_sessions.insert(other_key, other);
                            }
                            session.state = IntroductionState::Complete;
                        }
                    }
                    let introduction_id = session.introduction_id;
                    state.introduction_sessions.insert(key, session);
                    let all_complete = state
                        .introduction_sessions
                        .values()
                        .filter(|session| session.introduction_id == introduction_id)
                        .all(|session| session.state == IntroductionState::Complete);
                    if all_complete {
                        if let Some(introduction) = state.introductions.get_mut(&introduction_id) {
                            introduction.status = IntroductionStatus::Accepted;
                            updated = Some(introduction.clone());
                        }
                    }
                }
                IntroductionMessage::Abort(abort) => {
                    if let Some(mut session) = state
                        .introduction_sessions
                        .remove(&(abort.session_id, contact_id.get()))
                    {
                        session.state = IntroductionState::Declined;
                        if let Some(introduction) =
                            state.introductions.get_mut(&session.introduction_id)
                        {
                            introduction.status = IntroductionStatus::Declined;
                            updated = Some(introduction.clone());
                        }
                        let introduction_id = session.introduction_id;
                        state
                            .introduction_sessions
                            .insert((abort.session_id, contact_id.get()), session);
                        if let Some(introduction) = state.introductions.get_mut(&introduction_id) {
                            introduction.status = IntroductionStatus::Declined;
                            updated = Some(introduction.clone());
                        }
                    }
                }
            }
        }
        if let Some(error) = failed {
            return Err(error);
        }
        if let Some(author) = completed_author {
            let _ = self.add_contact(author, None, false);
        }
        self.persist()?;
        if let Some(introduction) = created {
            self.broadcast(&BriarEvent::IntroductionCreated(introduction));
        }
        if let Some(introduction) = updated {
            self.broadcast(&BriarEvent::IntroductionUpdated(introduction));
        }
        Ok(None)
    }

    fn send_introduction_auth(
        &self,
        session: &mut IntroductionSession,
        seed: &[u8; 32],
        timestamp: u64,
    ) -> Result<(), BriarError> {
        let local_accept = session
            .local_accept
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction local accept is missing".into()))?;
        let remote_accept = session
            .remote_accept
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction remote accept is missing".into()))?;
        let ephemeral = session
            .ephemeral
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction ephemeral key is missing".into()))?;
        let alice = intro::is_alice(session.local, session.remote);
        let master = intro::derive_master_key(
            ephemeral,
            &local_accept.ephemeral_public,
            &remote_accept.ephemeral_public,
            alice,
        )?;
        let local_mac = intro::derive_mac_key(&master, alice)?;
        let mac = intro::auth_mac(
            &local_mac,
            session.introducer,
            session.local,
            local_accept,
            session.remote,
            remote_accept,
        )?;
        let keypair = SignatureKeyPair::from_seed(seed);
        let signature = intro::sign_auth(&local_mac, &keypair)?;
        let body = IntroductionMessage::Auth(AuthMessage {
            session_id: session.session_id,
            previous: [0u8; 32],
            mac,
            signature,
        })
        .encode()?;
        let message = self
            .core
            .messages()
            .create_message(&session.group_id, timestamp, &body)
            .map_err(map_sync)?;
        session.local_messages.push(message);
        session.master_key = Some(master);
        session.mac_key = Some(local_mac);
        session.state = IntroductionState::AwaitAuth;
        Ok(())
    }

    fn send_introduction_activate(
        &self,
        session: &mut IntroductionSession,
        timestamp: u64,
    ) -> Result<(), BriarError> {
        let mac_key = session
            .mac_key
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction MAC key is missing".into()))?;
        let mac = intro::activate_mac(mac_key)?;
        let body = IntroductionMessage::Activate(ActivateMessage {
            session_id: session.session_id,
            previous: [0u8; 32],
            mac,
        })
        .encode()?;
        let message = self
            .core
            .messages()
            .create_message(&session.group_id, timestamp, &body)
            .map_err(map_sync)?;
        session.local_messages.push(message);
        session.state = IntroductionState::AwaitActivate;
        Ok(())
    }

    fn verify_introduction_auth(
        &self,
        session: &IntroductionSession,
        auth: &AuthMessage,
    ) -> Result<bool, BriarError> {
        let local_accept = session
            .local_accept
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction local accept is missing".into()))?;
        let remote_accept = session
            .remote_accept
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction remote accept is missing".into()))?;
        let master = session
            .master_key
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction master key is missing".into()))?;
        let alice = intro::is_alice(session.local, session.remote);
        let remote_mac = intro::derive_mac_key(master, !alice)?;
        Ok(intro::verify_auth_mac(
            &auth.mac,
            &remote_mac,
            session.introducer,
            session.remote,
            remote_accept,
            session.local,
            local_accept,
        )? && intro::verify_auth_signature(
            &auth.signature,
            &remote_mac,
            session.remote_author.public_key(),
        )?)
    }

    fn verify_introduction_activate(
        &self,
        session: &IntroductionSession,
        activate: &ActivateMessage,
    ) -> Result<bool, BriarError> {
        let master = session
            .master_key
            .as_ref()
            .ok_or_else(|| BriarError::Internal("introduction master key is missing".into()))?;
        let alice = intro::is_alice(session.local, session.remote);
        let remote_mac = intro::derive_mac_key(master, !alice)?;
        bramble_crypto::verify_mac(&activate.mac, intro::LABEL_ACTIVATE_MAC, &remote_mac, &[])
            .map_err(|error| BriarError::Internal(error.to_string()))
    }

    fn import_avatar_message(
        &self,
        message: Message,
        author_id: AuthorId,
    ) -> Result<Option<ConversationMessage>, BriarError> {
        let local_author_id = {
            let state = self.state.read().expect("briar state lock poisoned");
            *state.identity.author().id()
        };
        if author_id == local_author_id {
            return Err(BriarError::InvalidArgument(
                "received avatar update in the local author's group".into(),
            ));
        }
        let (version, content_type, data) = decode_avatar_message(message.body())?;
        let avatar = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if let Some(existing) = state.avatars.get(&author_id) {
                if version <= existing.version {
                    return Ok(None);
                }
            }
            let avatar = Avatar {
                author_id,
                content_type,
                data,
                version,
            };
            state.avatars.insert(author_id, avatar.clone());
            state.avatar_messages.insert(author_id, message);
            avatar
        };
        self.persist()?;
        self.broadcast(&BriarEvent::AvatarUpdated(avatar));
        Ok(None)
    }

    /// Writes the local history of a shared blog/forum/private group as sync
    /// records. The caller supplies the encrypted transport stream.
    pub fn write_group_sync_stream<W: Write>(
        &self,
        group_id: GroupId,
        writer: W,
    ) -> Result<(), BriarError> {
        self.ensure_running()?;
        let messages: Vec<Message> = {
            let state = self.state.read().expect("briar state lock poisoned");
            if let Some(record) = state.blogs.get(&group_id) {
                let mut messages: Vec<Message> = record
                    .posts
                    .iter()
                    .map(|stored| stored.sync_message.clone())
                    .collect();
                messages.extend(
                    record
                        .comments
                        .iter()
                        .map(|stored| stored.sync_message.clone()),
                );
                messages
            } else if let Some(record) = state.forums.get(&group_id) {
                record
                    .posts
                    .iter()
                    .map(|stored| stored.sync_message.clone())
                    .collect()
            } else if let Some(record) = state.private_groups.get(&group_id) {
                let mut messages: Vec<Message> = record
                    .messages
                    .iter()
                    .map(|stored| stored.sync_message.clone())
                    .collect();
                messages.extend(record.joins.iter().cloned());
                messages
            } else {
                return Err(BriarError::NotFound);
            }
        };
        let mut writer = SyncRecordWriter::new(writer);
        writer
            .write_versions(&Versions::new(SUPPORTED_VERSIONS.to_vec()))
            .map_err(map_sync)?;
        if !messages.is_empty() {
            let ids = messages.iter().map(|message| *message.id()).collect();
            writer.write_offer(&Offer::new(ids)).map_err(map_sync)?;
            for message in &messages {
                writer.write_message(message).map_err(map_sync)?;
            }
        }
        writer.flush().map_err(map_sync)
    }

    /// Reads group posts for an already-known shared blog/forum/private group.
    pub fn read_group_sync_stream<R: Read>(&self, reader: R) -> Result<usize, BriarError> {
        self.ensure_running()?;
        let mut reader = SyncRecordReader::new(reader);
        let mut imported = Vec::new();
        loop {
            if reader.eof().map_err(map_sync)? {
                break;
            }
            if reader.has_versions().map_err(map_sync)? {
                reader.read_versions().map_err(map_sync)?;
            } else if reader.has_offer().map_err(map_sync)? {
                reader.read_offer().map_err(map_sync)?;
            } else if reader.has_message().map_err(map_sync)? {
                let message = reader.read_message().map_err(map_sync)?;
                self.import_group_message(message)?;
                imported.push(());
            } else {
                return Err(BriarError::Unsupported(
                    "unexpected record in group sync stream".into(),
                ));
            }
        }
        Ok(imported.len())
    }

    fn import_group_message(&self, message: Message) -> Result<(), BriarError> {
        let group_id = *message.group_id();
        let imported = {
            let mut state = self.state.write().expect("briar state lock poisoned");
            if let Some(record) = state.blogs.get_mut(&group_id) {
                if record
                    .posts
                    .iter()
                    .any(|stored| stored.post.id == *message.id())
                    || record
                        .comments
                        .iter()
                        .any(|stored| stored.comment.id == *message.id())
                {
                    return Ok(());
                }
                let author = record.blog.author.clone();
                let first = bramble_bdf::Reader::new(message.body())
                    .read_value()
                    .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                let is_comment = matches!(first, Value::List(ref items) if matches!(items.first(), Some(Value::Int(BLOG_COMMENT_TYPE))));
                if is_comment {
                    let (text, parent_id) = decode_and_verify_blog_comment(
                        &self.core,
                        message.body(),
                        group_id,
                        message.timestamp(),
                        &author,
                    )?;
                    let parent_exists = record
                        .posts
                        .iter()
                        .any(|stored| stored.post.id == parent_id)
                        || record
                            .comments
                            .iter()
                            .any(|stored| stored.comment.id == parent_id);
                    if !parent_exists {
                        return Err(BriarError::NotFound);
                    }
                    let comment = BlogComment {
                        id: *message.id(),
                        blog_id: group_id,
                        parent_id,
                        author,
                        timestamp: message.timestamp(),
                        text,
                        local: false,
                        read: false,
                    };
                    record.comments.push(StoredBlogComment {
                        comment: comment.clone(),
                        sync_message: message,
                    });
                    GroupImported::BlogComment(comment)
                } else {
                    let text = decode_and_verify_blog_post(
                        &self.core,
                        message.body(),
                        group_id,
                        message.timestamp(),
                        &author,
                    )?;
                    let post = BlogPost {
                        id: *message.id(),
                        blog_id: group_id,
                        author,
                        timestamp: message.timestamp(),
                        text,
                        local: false,
                        read: false,
                    };
                    record.posts.push(StoredBlogPost {
                        post: post.clone(),
                        sync_message: message,
                    });
                    GroupImported::Blog(post)
                }
            } else if let Some(record) = state.forums.get_mut(&group_id) {
                if record
                    .posts
                    .iter()
                    .any(|stored| stored.post.id == *message.id())
                {
                    return Ok(());
                }
                let (author, text, parent) =
                    decode_forum_post(&self.core, message.body(), group_id, message.timestamp())?;
                let post = ForumPost {
                    id: *message.id(),
                    forum_id: group_id,
                    author,
                    timestamp: message.timestamp(),
                    text,
                    parent,
                    local: false,
                    read: false,
                };
                record.posts.push(StoredForumPost {
                    post: post.clone(),
                    sync_message: message,
                });
                GroupImported::Forum(post)
            } else if let Some(record) = state.private_groups.get_mut(&group_id) {
                let first = bramble_bdf::Reader::new(message.body())
                    .read_value()
                    .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                let is_join = matches!(first, Value::List(ref items) if matches!(items.first(), Some(Value::Int(0))));
                if is_join {
                    if record.joins.iter().any(|join| *join.id() == *message.id()) {
                        return Ok(());
                    }
                    let member = decode_private_group_join(
                        &self.core,
                        message.body(),
                        group_id,
                        message.timestamp(),
                    )?;
                    record.joins.push(message);
                    let member_id = *member.id();
                    if !record.group.members.contains(&member_id) {
                        record.group.members.push(member_id);
                        record.group.members.sort();
                    }
                    GroupImported::PrivateGroupUpdated(record.group.clone())
                } else {
                    if record
                        .messages
                        .iter()
                        .any(|stored| stored.message.id == *message.id())
                    {
                        return Ok(());
                    }
                    let (author, text, parent) = decode_and_verify_private_group_message(
                        &self.core,
                        message.body(),
                        group_id,
                        message.timestamp(),
                    )?;
                    let dto = PrivateGroupMessage {
                        id: *message.id(),
                        group_id,
                        author,
                        timestamp: message.timestamp(),
                        text,
                        parent,
                        local: false,
                    };
                    record.messages.push(StoredPrivateGroupMessage {
                        message: dto.clone(),
                        sync_message: message,
                    });
                    GroupImported::PrivateGroup(dto)
                }
            } else {
                return Err(BriarError::NotFound);
            }
        };
        self.persist()?;
        match imported {
            GroupImported::Blog(post) => {
                self.broadcast(&BriarEvent::BlogPostAdded(post));
            }
            GroupImported::BlogComment(comment) => {
                self.broadcast(&BriarEvent::BlogCommentAdded(comment));
            }
            GroupImported::Forum(post) => {
                self.broadcast(&BriarEvent::ForumPostAdded(post));
            }
            GroupImported::PrivateGroup(message) => {
                self.broadcast(&BriarEvent::PrivateGroupMessageAdded(message));
            }
            GroupImported::PrivateGroupUpdated(group) => {
                self.broadcast(&BriarEvent::PrivateGroupUpdated(group));
            }
        }
        Ok(())
    }

    fn sharing_group_info(
        &self,
        group_id: GroupId,
    ) -> Result<Option<(ContactId, SharingKind)>, BriarError> {
        let state = self.state.read().expect("briar state lock poisoned");
        let local_author = *state.identity.author().id();
        for (contact_id, record) in &state.contacts {
            let remote_author = *record.contact.author.id();
            for kind in [
                SharingKind::Blog,
                SharingKind::Forum,
                SharingKind::PrivateGroup,
            ] {
                if contact_sharing_group(&self.core, local_author, remote_author, kind)? == group_id
                {
                    return Ok(Some((ContactId::new(*contact_id), kind)));
                }
            }
        }
        Ok(None)
    }

    fn import_sharing_message(
        &self,
        message: Message,
        contact_id: ContactId,
        kind: SharingKind,
    ) -> Result<Option<ConversationMessage>, BriarError> {
        let value = bramble_bdf::decode_exact(message.body())
            .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
        let Value::List(items) = value else {
            return Err(BriarError::InvalidArgument(
                "sharing message body must be a list".into(),
            ));
        };
        let Some(Value::Int(message_type)) = items.first() else {
            return Err(BriarError::InvalidArgument(
                "sharing message type must be an integer".into(),
            ));
        };
        if *message_type == SHARING_INVITE_TYPE {
            let local_author = {
                let state = self.state.read().expect("briar state lock poisoned");
                state.identity.author().clone()
            };
            let (descriptor, creator_signature, invite_timestamp) =
                if kind == SharingKind::PrivateGroup {
                    let (descriptor, signature) = parse_private_group_invite(
                        &self.core,
                        *message.group_id(),
                        message.timestamp(),
                        &items,
                    )?;
                    (descriptor, Some(signature), message.timestamp())
                } else {
                    if items.len() != 4 {
                        return Err(BriarError::InvalidArgument(
                            "invalid sharing invite message".into(),
                        ));
                    }
                    (
                        parse_sharing_descriptor(&self.core, kind, &items[2], &local_author)?,
                        None,
                        0,
                    )
                };
            let invitation = {
                let mut state = self.state.write().expect("briar state lock poisoned");
                if state.sharing_invitations.contains_key(message.id()) {
                    return Ok(None);
                }
                let contact = state
                    .contacts
                    .get(&contact_id.get())
                    .ok_or(BriarError::NotFound)?
                    .contact
                    .clone();
                let invitation = SharingInvitation {
                    id: *message.id(),
                    contact_id,
                    descriptor,
                    inviter: *contact.author.id(),
                    timestamp: message.timestamp(),
                    status: SharingInvitationStatus::Pending,
                    creator_signature,
                    invite_timestamp,
                };
                state
                    .sharing_invitations
                    .insert(*message.id(), invitation.clone());
                state.sharing_states.insert(
                    (
                        share_target_kind(invitation.descriptor.target),
                        invitation.descriptor.target.group_id(),
                        invitation.contact_id,
                    ),
                    SharingState::LocalInvited,
                );
                invitation
            };
            self.persist()?;
            self.broadcast(&BriarEvent::SharingInvitationReceived(invitation));
        } else if items.len() == 3 {
            if let Value::Raw(group_id) = &items[1] {
                let group_id = GroupId::from_slice(group_id)
                    .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                let target = match kind {
                    SharingKind::Blog => ShareTarget::Blog(group_id),
                    SharingKind::Forum => ShareTarget::Forum(group_id),
                    SharingKind::PrivateGroup => ShareTarget::PrivateGroup(group_id),
                };
                let key = (share_target_kind(target), group_id, contact_id);
                let (removed, new_state) = {
                    let mut state = self.state.write().expect("briar state lock poisoned");
                    match *message_type {
                        SHARING_ACCEPT_TYPE => {
                            state.sharing_states.insert(key, SharingState::Sharing);
                            (None, Some(SharingState::Sharing))
                        }
                        SHARING_DECLINE_TYPE => {
                            state.sharing_states.insert(key, SharingState::Start);
                            (None, Some(SharingState::Start))
                        }
                        SHARING_LEAVE_TYPE => {
                            state.sharing_states.insert(key, SharingState::LocalLeft);
                            (None, Some(SharingState::LocalLeft))
                        }
                        SHARING_ABORT_TYPE => {
                            state
                                .sharing_states
                                .insert(key, SharingState::RemoteHanging);
                            (None, Some(SharingState::RemoteHanging))
                        }
                        _ => {
                            let share = state.shares.remove(&key);
                            state.sharing_states.remove(&key);
                            (share, None)
                        }
                    }
                };
                if let Some(share) = removed {
                    self.persist()?;
                    self.broadcast(&BriarEvent::ShareRemoved(share));
                } else if new_state.is_some() {
                    self.persist()?;
                }
            }
        }
        Ok(None)
    }
}

fn author_to_value(author: &Author) -> Value {
    Value::List(vec![
        Value::Int(i64::from(author.format_version())),
        Value::String(author.name().to_owned()),
        Value::Raw(author.public_key().as_bytes().to_vec()),
    ])
}

fn state_identity_author(identity: &PersistedIdentity) -> Result<Author, BriarError> {
    restore_author(&identity.author)
}

fn parse_author_value(core: &BrambleCore, value: &Value) -> Result<Author, BriarError> {
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument("author must be a list".into()));
    };
    if items.len() != 3 {
        return Err(BriarError::InvalidArgument("invalid author list".into()));
    }
    let Value::Int(format_version) = items[0] else {
        return Err(BriarError::InvalidArgument(
            "author format version must be an integer".into(),
        ));
    };
    let Value::String(name) = &items[1] else {
        return Err(BriarError::InvalidArgument(
            "author name must be a string".into(),
        ));
    };
    let Value::Raw(public_key) = &items[2] else {
        return Err(BriarError::InvalidArgument(
            "author public key must be raw".into(),
        ));
    };
    if format_version != i64::from(bramble_api::AUTHOR_FORMAT_VERSION) {
        return Err(BriarError::InvalidArgument(
            "unsupported author format version".into(),
        ));
    }
    let public_key: [u8; 32] = public_key
        .as_slice()
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("author public key must be 32 bytes".into()))?;
    core.authors()
        .create_author(name, SignaturePublicKey::from_bytes(public_key))
        .map_err(map_identity)
}

fn decode_private_group_join(
    core: &BrambleCore,
    body: &[u8],
    group_id: GroupId,
    timestamp: u64,
) -> Result<Author, BriarError> {
    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "group join body is not a list".into(),
        ));
    };
    if items.len() != 4 || !matches!(items[0], Value::Int(0)) {
        return Err(BriarError::InvalidArgument(
            "invalid private group join body".into(),
        ));
    }
    let member_value = items[1].clone();
    let invite_value = items[2].clone();
    let Value::Raw(signature) = &items[3] else {
        return Err(BriarError::InvalidArgument(
            "private group join signature must be raw bytes".into(),
        ));
    };
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("join signature must be 64 bytes".into()))?;
    let member = parse_author_value(core, &member_value)?;
    let signed = bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(group_id.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| BriarError::InvalidArgument("timestamp does not fit BDF".into()))?,
        ),
        member_value,
        invite_value,
    ]));
    let valid = core
        .crypto()
        .verify_signature(
            &Signature::from_bytes(signature),
            PRIVATE_GROUP_JOIN_LABEL,
            &signed,
            member.public_key(),
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    if !valid {
        return Err(BriarError::InvalidArgument(
            "private group join signature is invalid".into(),
        ));
    }
    Ok(member)
}

fn decode_and_verify_private_group_message(
    core: &BrambleCore,
    body: &[u8],
    group_id: GroupId,
    timestamp: u64,
) -> Result<(Author, String, Option<ApiMessageId>), BriarError> {
    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "group message body is not a list".into(),
        ));
    };
    if items.len() != 6 || !matches!(items[0], Value::Int(PRIVATE_GROUP_POST_TYPE)) {
        return Err(BriarError::InvalidArgument(
            "invalid private group message body".into(),
        ));
    }
    let author = parse_author_value(core, &items[1])?;
    let parent = match &items[2] {
        Value::Null => None,
        Value::Raw(parent) => Some(
            ApiMessageId::from_slice(parent)
                .map_err(|error| BriarError::InvalidArgument(error.to_string()))?,
        ),
        _ => {
            return Err(BriarError::InvalidArgument(
                "private group parent must be raw bytes or null".into(),
            ))
        }
    };
    let previous_value = match &items[3] {
        Value::Null => Value::Null,
        Value::Raw(previous) => Value::Raw(previous.clone()),
        _ => {
            return Err(BriarError::InvalidArgument(
                "private group previous message must be raw bytes or null".into(),
            ))
        }
    };
    let Value::String(text) = &items[4] else {
        return Err(BriarError::InvalidArgument(
            "private group text is not a string".into(),
        ));
    };
    let Value::Raw(signature) = &items[5] else {
        return Err(BriarError::InvalidArgument(
            "private group signature is not raw".into(),
        ));
    };
    let signature: [u8; 64] = signature.as_slice().try_into().map_err(|_| {
        BriarError::InvalidArgument("private group signature must be 64 bytes".into())
    })?;
    let author_value = author_to_value(&author);
    let parent_value = parent
        .map(|parent| Value::Raw(parent.as_bytes().to_vec()))
        .unwrap_or(Value::Null);
    let signed = bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(group_id.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| BriarError::InvalidArgument("timestamp does not fit BDF".into()))?,
        ),
        author_value,
        parent_value,
        previous_value,
        Value::String(text.clone()),
    ]));
    let valid = core
        .crypto()
        .verify_signature(
            &Signature::from_bytes(signature),
            PRIVATE_GROUP_POST_SIGNING_LABEL,
            &signed,
            author.public_key(),
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    if !valid {
        return Err(BriarError::Storage(
            "private group message signature is invalid".into(),
        ));
    }
    Ok((author, text.clone(), parent))
}

fn decode_and_verify_forum_post(
    core: &BrambleCore,
    body: &[u8],
    forum_id: GroupId,
    timestamp: u64,
    author: &Author,
) -> Result<(String, Option<ApiMessageId>), BriarError> {
    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "forum post body is not a list".into(),
        ));
    };
    if items.len() != 4 {
        return Err(BriarError::InvalidArgument(
            "invalid forum post body".into(),
        ));
    }
    let parent = match &items[0] {
        Value::Null => None,
        Value::Raw(parent) => Some(
            ApiMessageId::from_slice(parent)
                .map_err(|error| BriarError::InvalidArgument(error.to_string()))?,
        ),
        _ => {
            return Err(BriarError::InvalidArgument(
                "forum parent must be raw bytes or null".into(),
            ))
        }
    };
    let author_value = author_to_value(author);
    if items[1] != author_value {
        return Err(BriarError::Storage(
            "forum post author does not match its metadata".into(),
        ));
    }
    let Value::String(text) = &items[2] else {
        return Err(BriarError::InvalidArgument(
            "forum post text is not a string".into(),
        ));
    };
    let Value::Raw(signature) = &items[3] else {
        return Err(BriarError::InvalidArgument(
            "forum post signature is not raw".into(),
        ));
    };
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("forum signature must be 64 bytes".into()))?;
    let parent_value = parent
        .map(|parent| Value::Raw(parent.as_bytes().to_vec()))
        .unwrap_or(Value::Null);
    let signed = bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(forum_id.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| BriarError::InvalidArgument("timestamp does not fit BDF".into()))?,
        ),
        parent_value,
        author_value,
        Value::String(text.clone()),
    ]));
    let valid = core
        .crypto()
        .verify_signature(
            &Signature::from_bytes(signature),
            FORUM_POST_SIGNING_LABEL,
            &signed,
            author.public_key(),
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    if !valid {
        return Err(BriarError::Storage(
            "forum post signature is invalid".into(),
        ));
    }
    Ok((text.clone(), parent))
}

fn feed_entry_html(entry: &FeedEntry) -> String {
    let mut text = String::new();
    if !entry.title.is_empty() {
        text.push_str("<h1>");
        text.push_str(&escape_html(&entry.title));
        text.push_str("</h1>");
    }
    if !entry.summary.is_empty() {
        text.push_str("<p>");
        text.push_str(&escape_html(&entry.summary));
        text.push_str("</p>");
    }
    if let Some(link) = &entry.link {
        let link = escape_html(link);
        text.push_str("<p><a href=\"");
        text.push_str(&link);
        text.push_str("\">");
        text.push_str(&link);
        text.push_str("</a></p>");
    }
    if text.len() > MAX_BLOG_POST_TEXT_LENGTH {
        text = truncate_utf8(&text, MAX_BLOG_POST_TEXT_LENGTH);
    }
    text
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn truncate_utf8(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = 0;
    for (index, character) in value.char_indices() {
        let next = index + character.len_utf8();
        if next > max {
            break;
        }
        end = next;
    }
    value[..end].to_owned()
}

fn truncate_author_name(name: &str) -> String {
    let max = bramble_api::identity::MAX_AUTHOR_NAME_LENGTH;
    if name.len() <= max {
        return name.to_owned();
    }
    let mut end = 0;
    for (index, character) in name.char_indices() {
        let next = index + character.len_utf8();
        if next > max {
            break;
        }
        end = next;
    }
    if end == 0 {
        name.chars().next().map(String::from).unwrap_or_default()
    } else {
        name[..end].to_owned()
    }
}

fn introduction_contact_for_group(
    core: &BrambleCore,
    state: &State,
    group_id: GroupId,
) -> Result<Option<ContactId>, BriarError> {
    let local = *state.identity.author().id();
    for record in state.contacts.values() {
        let remote = *record.contact.author.id();
        if introduction_group_id(core, local, remote)? == group_id {
            return Ok(Some(record.contact.id));
        }
    }
    Ok(None)
}

fn introduction_group_id(
    core: &BrambleCore,
    local: AuthorId,
    remote: AuthorId,
) -> Result<GroupId, BriarError> {
    let (first, second) = if local.as_bytes() < remote.as_bytes() {
        (local, remote)
    } else {
        (remote, local)
    };
    let descriptor = bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(first.as_bytes().to_vec()),
        Value::Raw(second.as_bytes().to_vec()),
    ]));
    let client_id =
        ClientId::new(intro::CLIENT_ID).map_err(|error| BriarError::Internal(error.to_string()))?;
    let group = core
        .groups()
        .create_group(&client_id, intro::MAJOR_VERSION, &descriptor)
        .map_err(map_sync)?;
    Ok(*group.id())
}

fn avatar_group_id(core: &BrambleCore, author_id: AuthorId) -> Result<GroupId, BriarError> {
    let client_id =
        ClientId::new(AVATAR_CLIENT_ID).map_err(|error| BriarError::Internal(error.to_string()))?;
    let group = core
        .groups()
        .create_group(&client_id, AVATAR_MAJOR_VERSION, author_id.as_bytes())
        .map_err(map_sync)?;
    Ok(*group.id())
}

fn avatar_author_for_group(
    core: &BrambleCore,
    state: &State,
    group_id: GroupId,
) -> Result<Option<AuthorId>, BriarError> {
    let local_author_id = *state.identity.author().id();
    if avatar_group_id(core, local_author_id)? == group_id {
        return Ok(Some(local_author_id));
    }
    for record in state.contacts.values() {
        let author_id = *record.contact.author.id();
        if avatar_group_id(core, author_id)? == group_id {
            return Ok(Some(author_id));
        }
    }
    Ok(None)
}

fn decode_avatar_message(body: &[u8]) -> Result<(u64, String, Vec<u8>), BriarError> {
    let mut reader = bramble_bdf::Reader::new(body);
    let descriptor = reader
        .read_value()
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let data = reader.into_inner();
    let Value::List(items) = descriptor else {
        return Err(BriarError::InvalidArgument(
            "avatar descriptor is not a list".into(),
        ));
    };
    if items.len() != 3 || !matches!(items[0], Value::Int(AVATAR_UPDATE_TYPE)) {
        return Err(BriarError::InvalidArgument(
            "invalid avatar descriptor".into(),
        ));
    }
    let Value::Int(version) = items[1] else {
        return Err(BriarError::InvalidArgument(
            "avatar version is not an integer".into(),
        ));
    };
    let Value::String(content_type) = &items[2] else {
        return Err(BriarError::InvalidArgument(
            "avatar content type is not a string".into(),
        ));
    };
    if content_type.is_empty() || content_type.len() > MAX_AVATAR_CONTENT_TYPE_LENGTH {
        return Err(BriarError::InvalidArgument(
            "avatar content type has invalid length".into(),
        ));
    }
    if data.is_empty() || data.len() > MAX_AVATAR_SIZE {
        return Err(BriarError::InvalidArgument(
            "avatar data has invalid length".into(),
        ));
    }
    Ok((
        u64::try_from(version)
            .map_err(|_| BriarError::InvalidArgument("avatar version is negative".into()))?,
        content_type.clone(),
        data.to_vec(),
    ))
}

fn decode_and_verify_blog_post(
    core: &BrambleCore,
    body: &[u8],
    blog_id: GroupId,
    timestamp: u64,
    author: &Author,
) -> Result<String, BriarError> {
    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "blog post body is not a list".into(),
        ));
    };
    if items.len() != 3 || !matches!(items[0], Value::Int(BLOG_POST_TYPE)) {
        return Err(BriarError::InvalidArgument("invalid blog post body".into()));
    }
    let Value::String(text) = &items[1] else {
        return Err(BriarError::InvalidArgument(
            "blog post text is not a string".into(),
        ));
    };
    let Value::Raw(signature) = &items[2] else {
        return Err(BriarError::InvalidArgument(
            "blog post signature is not raw".into(),
        ));
    };
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("blog signature must be 64 bytes".into()))?;
    let signed = bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(blog_id.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| BriarError::InvalidArgument("timestamp does not fit BDF".into()))?,
        ),
        Value::String(text.clone()),
    ]));
    let valid = core
        .crypto()
        .verify_signature(
            &Signature::from_bytes(signature),
            BLOG_POST_SIGNING_LABEL,
            &signed,
            author.public_key(),
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    if !valid {
        return Err(BriarError::Storage("blog post signature is invalid".into()));
    }
    Ok(text.clone())
}

const SHARING_INVITE_TYPE: i64 = 0;
const SHARING_ACCEPT_TYPE: i64 = 1;
const SHARING_DECLINE_TYPE: i64 = 2;
const SHARING_LEAVE_TYPE: i64 = 3;
const SHARING_ABORT_TYPE: i64 = 4;

fn private_group_invite_token(
    contact_group: GroupId,
    private_group: GroupId,
    timestamp: u64,
) -> Result<Vec<u8>, BriarError> {
    Ok(bramble_bdf::to_vec(&Value::List(vec![
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| BriarError::InvalidArgument("timestamp does not fit BDF".into()))?,
        ),
        Value::Raw(contact_group.as_bytes().to_vec()),
        Value::Raw(private_group.as_bytes().to_vec()),
    ])))
}

struct PrivateGroupInviteParams<'a> {
    creator: &'a Author,
    name: &'a str,
    salt: &'a [u8],
    contact_group: GroupId,
    private_group: GroupId,
    timestamp: u64,
    creator_keypair: &'a SignatureKeyPair,
    crypto: &'a dyn CryptoService,
}

fn private_group_invite_body(params: &PrivateGroupInviteParams<'_>) -> Result<Vec<u8>, BriarError> {
    let token =
        private_group_invite_token(params.contact_group, params.private_group, params.timestamp)?;
    let signature = params
        .crypto
        .sign(PRIVATE_GROUP_INVITE_LABEL, &token, params.creator_keypair)
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    Ok(bramble_bdf::to_vec(&Value::List(vec![
        Value::Int(SHARING_INVITE_TYPE),
        author_to_value(params.creator),
        Value::String(params.name.to_owned()),
        Value::Raw(params.salt.to_vec()),
        Value::Null,
        Value::Raw(signature.as_bytes().to_vec()),
    ])))
}

fn parse_private_group_invite(
    core: &BrambleCore,
    contact_group: GroupId,
    timestamp: u64,
    items: &[Value],
) -> Result<(SharedGroupDescriptor, Vec<u8>), BriarError> {
    if items.len() != 6 || !matches!(items[0], Value::Int(SHARING_INVITE_TYPE)) {
        return Err(BriarError::InvalidArgument(
            "invalid private group invite".into(),
        ));
    }
    let creator = parse_author_value(core, &items[1])?;
    let Value::String(name) = &items[2] else {
        return Err(BriarError::InvalidArgument(
            "private group name must be a string".into(),
        ));
    };
    let Value::Raw(salt) = &items[3] else {
        return Err(BriarError::InvalidArgument(
            "private group salt must be raw bytes".into(),
        ));
    };
    let Value::Raw(signature) = &items[5] else {
        return Err(BriarError::InvalidArgument(
            "private group invite signature must be raw bytes".into(),
        ));
    };
    let descriptor = bramble_bdf::to_vec(&Value::List(vec![
        author_to_value(&creator),
        Value::String(name.clone()),
        Value::Raw(salt.clone()),
    ]));
    let client_id = ClientId::new("org.briarproject.briar.privategroup")
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    let group = core
        .groups()
        .create_group(&client_id, 0, &descriptor)
        .map_err(map_sync)?;
    let token = private_group_invite_token(contact_group, *group.id(), timestamp)?;
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("invite signature must be 64 bytes".into()))?;
    let valid = core
        .crypto()
        .verify_signature(
            &Signature::from_bytes(signature),
            PRIVATE_GROUP_INVITE_LABEL,
            &token,
            creator.public_key(),
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    if !valid {
        return Err(BriarError::InvalidArgument(
            "private group invite signature is invalid".into(),
        ));
    }
    Ok((
        SharedGroupDescriptor {
            target: ShareTarget::PrivateGroup(*group.id()),
            name: name.clone(),
            salt: salt.clone(),
            creator,
        },
        signature.to_vec(),
    ))
}

fn sharing_invite_body(
    descriptor: &Value,
    previous: Option<ApiMessageId>,
) -> Result<Vec<u8>, BriarError> {
    let previous = previous
        .map(|previous| Value::Raw(previous.as_bytes().to_vec()))
        .unwrap_or(Value::Null);
    Ok(bramble_bdf::to_vec(&Value::List(vec![
        Value::Int(SHARING_INVITE_TYPE),
        previous,
        descriptor.clone(),
        Value::Null,
    ])))
}

fn sharing_response_body(
    accept: bool,
    group_id: GroupId,
    previous: Option<ApiMessageId>,
) -> Result<Vec<u8>, BriarError> {
    let previous = previous
        .map(|previous| Value::Raw(previous.as_bytes().to_vec()))
        .unwrap_or(Value::Null);
    Ok(bramble_bdf::to_vec(&Value::List(vec![
        Value::Int(if accept {
            SHARING_ACCEPT_TYPE
        } else {
            SHARING_DECLINE_TYPE
        }),
        Value::Raw(group_id.as_bytes().to_vec()),
        previous,
    ])))
}

fn ensure_shared_group(
    state: &mut State,
    descriptor: &SharedGroupDescriptor,
) -> Result<(), BriarError> {
    match descriptor.target {
        ShareTarget::Blog(id) => {
            state.blogs.entry(id).or_insert_with(|| BlogRecord {
                blog: Blog {
                    id,
                    author: descriptor.creator.clone(),
                    rss_feed: false,
                },
                posts: Vec::new(),
                comments: Vec::new(),
            });
        }
        ShareTarget::Forum(id) => {
            state.forums.entry(id).or_insert_with(|| ForumRecord {
                forum: Forum {
                    id,
                    name: descriptor.name.clone(),
                    salt: descriptor.salt.clone(),
                },
                posts: Vec::new(),
            });
        }
        ShareTarget::PrivateGroup(id) => {
            state
                .private_groups
                .entry(id)
                .or_insert_with(|| PrivateGroupRecord {
                    group: PrivateGroup {
                        id,
                        name: descriptor.name.clone(),
                        salt: descriptor.salt.clone(),
                        creator: descriptor.creator.clone(),
                        members: vec![*descriptor.creator.id()],
                    },
                    messages: Vec::new(),
                    joins: Vec::new(),
                });
        }
    }
    Ok(())
}

enum GroupImported {
    Blog(BlogPost),
    BlogComment(BlogComment),
    Forum(ForumPost),
    PrivateGroup(PrivateGroupMessage),
    PrivateGroupUpdated(PrivateGroup),
}

fn decode_and_verify_blog_comment(
    core: &BrambleCore,
    body: &[u8],
    blog_id: GroupId,
    timestamp: u64,
    author: &Author,
) -> Result<(Option<String>, bramble_sync::MessageId), BriarError> {
    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "blog comment body is not a list".into(),
        ));
    };
    if items.len() != 5 || !matches!(items[0], Value::Int(BLOG_COMMENT_TYPE)) {
        return Err(BriarError::InvalidArgument(
            "invalid blog comment body".into(),
        ));
    }
    let text = match &items[1] {
        Value::Null => None,
        Value::String(text) => {
            if text.is_empty() || text.len() > MAX_BLOG_COMMENT_TEXT_LENGTH {
                return Err(BriarError::InvalidArgument(
                    "blog comment text has invalid length".into(),
                ));
            }
            Some(text.clone())
        }
        _ => {
            return Err(BriarError::InvalidArgument(
                "blog comment text is not a string".into(),
            ))
        }
    };
    let parent_original = match &items[2] {
        Value::Raw(id) => {
            bramble_sync::MessageId::from_bytes(id.as_slice().try_into().map_err(|_| {
                BriarError::InvalidArgument("blog comment parent is not 32 bytes".into())
            })?)
        }
        _ => {
            return Err(BriarError::InvalidArgument(
                "blog comment parent is not raw".into(),
            ))
        }
    };
    let parent_current = match &items[3] {
        Value::Raw(id) => {
            bramble_sync::MessageId::from_bytes(id.as_slice().try_into().map_err(|_| {
                BriarError::InvalidArgument("blog comment parent is not 32 bytes".into())
            })?)
        }
        _ => {
            return Err(BriarError::InvalidArgument(
                "blog comment parent is not raw".into(),
            ))
        }
    };
    if parent_original != parent_current {
        return Err(BriarError::Unsupported(
            "wrapped blog comments are not supported".into(),
        ));
    }
    let Value::Raw(signature) = &items[4] else {
        return Err(BriarError::InvalidArgument(
            "blog comment signature is not raw".into(),
        ));
    };
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| BriarError::InvalidArgument("invalid blog comment signature".into()))?;
    let signed = bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(blog_id.as_bytes().to_vec()),
        Value::Int(
            i64::try_from(timestamp)
                .map_err(|_| BriarError::InvalidArgument("timestamp does not fit BDF".into()))?,
        ),
        match &text {
            Some(text) => Value::String(text.clone()),
            None => Value::Null,
        },
        Value::Raw(parent_original.as_bytes().to_vec()),
        Value::Raw(parent_current.as_bytes().to_vec()),
    ]));
    let valid = core
        .crypto()
        .verify_signature(
            &Signature::from_bytes(signature),
            BLOG_COMMENT_SIGNING_LABEL,
            &signed,
            author.public_key(),
        )
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    if !valid {
        return Err(BriarError::InvalidArgument(
            "invalid blog comment signature".into(),
        ));
    }
    Ok((text, parent_current))
}

fn decode_forum_post(
    core: &BrambleCore,
    body: &[u8],
    forum_id: GroupId,
    timestamp: u64,
) -> Result<(Author, String, Option<ApiMessageId>), BriarError> {
    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "forum post body is not a list".into(),
        ));
    };
    if items.len() != 4 {
        return Err(BriarError::InvalidArgument(
            "invalid forum post body".into(),
        ));
    }
    let author = parse_author_value(core, &items[1])?;
    let (text, parent) = decode_and_verify_forum_post(core, body, forum_id, timestamp, &author)?;
    Ok((author, text, parent))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SharingKind {
    Blog,
    Forum,
    PrivateGroup,
}

fn sharing_kind(target: ShareTarget) -> SharingKind {
    match target {
        ShareTarget::Blog(_) => SharingKind::Blog,
        ShareTarget::Forum(_) => SharingKind::Forum,
        ShareTarget::PrivateGroup(_) => SharingKind::PrivateGroup,
    }
}

fn sharing_client_id(kind: SharingKind) -> &'static str {
    match kind {
        SharingKind::Blog => "org.briarproject.briar.blog.sharing",
        SharingKind::Forum => "org.briarproject.briar.forum.sharing",
        SharingKind::PrivateGroup => "org.briarproject.briar.privategroup.invitation",
    }
}

fn contact_sharing_group(
    core: &BrambleCore,
    local: AuthorId,
    remote: AuthorId,
    kind: SharingKind,
) -> Result<GroupId, BriarError> {
    let descriptor = if local < remote {
        bramble_bdf::to_vec(&Value::List(vec![
            Value::Raw(local.as_bytes().to_vec()),
            Value::Raw(remote.as_bytes().to_vec()),
        ]))
    } else {
        bramble_bdf::to_vec(&Value::List(vec![
            Value::Raw(remote.as_bytes().to_vec()),
            Value::Raw(local.as_bytes().to_vec()),
        ]))
    };
    let client_id = ClientId::new(sharing_client_id(kind))
        .map_err(|error| BriarError::Internal(error.to_string()))?;
    core.groups()
        .create_group(&client_id, 0, &descriptor)
        .map(|group| *group.id())
        .map_err(map_sync)
}

fn sharing_descriptor_for_target(state: &State, target: ShareTarget) -> Result<Value, BriarError> {
    match target {
        ShareTarget::Blog(id) => {
            let blog = state.blogs.get(&id).ok_or(BriarError::NotFound)?;
            Ok(Value::List(vec![
                author_to_value(&blog.blog.author),
                Value::Bool(blog.blog.rss_feed),
            ]))
        }
        ShareTarget::Forum(id) => {
            let forum = state.forums.get(&id).ok_or(BriarError::NotFound)?;
            Ok(Value::List(vec![
                Value::String(forum.forum.name.clone()),
                Value::Raw(forum.forum.salt.clone()),
            ]))
        }
        ShareTarget::PrivateGroup(id) => {
            let group = state.private_groups.get(&id).ok_or(BriarError::NotFound)?;
            Ok(Value::List(vec![
                author_to_value(&group.group.creator),
                Value::String(group.group.name.clone()),
                Value::Raw(group.group.salt.clone()),
            ]))
        }
    }
}

fn parse_sharing_descriptor(
    core: &BrambleCore,
    kind: SharingKind,
    value: &Value,
    local_author: &Author,
) -> Result<SharedGroupDescriptor, BriarError> {
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "shareable descriptor must be a list".into(),
        ));
    };
    match kind {
        SharingKind::Blog => {
            if items.len() != 2 {
                return Err(BriarError::InvalidArgument(
                    "invalid blog descriptor".into(),
                ));
            }
            let author = parse_author_value(core, &items[0])?;
            if !matches!(items[1], Value::Bool(_)) {
                return Err(BriarError::InvalidArgument(
                    "blog rssFeed must be boolean".into(),
                ));
            }
            let descriptor = bramble_bdf::to_vec(value);
            let client_id = ClientId::new("org.briarproject.briar.blog")
                .map_err(|error| BriarError::Internal(error.to_string()))?;
            let group = core
                .groups()
                .create_group(&client_id, 0, &descriptor)
                .map_err(map_sync)?;
            Ok(SharedGroupDescriptor {
                target: ShareTarget::Blog(*group.id()),
                name: author.name().to_owned(),
                salt: Vec::new(),
                creator: author,
            })
        }
        SharingKind::Forum => {
            if items.len() != 2 {
                return Err(BriarError::InvalidArgument(
                    "invalid forum descriptor".into(),
                ));
            }
            let Value::String(name) = &items[0] else {
                return Err(BriarError::InvalidArgument(
                    "forum name must be a string".into(),
                ));
            };
            let Value::Raw(salt) = &items[1] else {
                return Err(BriarError::InvalidArgument(
                    "forum salt must be raw bytes".into(),
                ));
            };
            let descriptor = bramble_bdf::to_vec(value);
            let client_id = ClientId::new("org.briarproject.briar.forum")
                .map_err(|error| BriarError::Internal(error.to_string()))?;
            let group = core
                .groups()
                .create_group(&client_id, 0, &descriptor)
                .map_err(map_sync)?;
            Ok(SharedGroupDescriptor {
                target: ShareTarget::Forum(*group.id()),
                name: name.clone(),
                salt: salt.clone(),
                creator: local_author.clone(),
            })
        }
        SharingKind::PrivateGroup => {
            if items.len() != 3 {
                return Err(BriarError::InvalidArgument(
                    "invalid private group descriptor".into(),
                ));
            }
            let creator = parse_author_value(core, &items[0])?;
            let Value::String(name) = &items[1] else {
                return Err(BriarError::InvalidArgument(
                    "private group name must be a string".into(),
                ));
            };
            let Value::Raw(salt) = &items[2] else {
                return Err(BriarError::InvalidArgument(
                    "private group salt must be raw bytes".into(),
                ));
            };
            let descriptor = bramble_bdf::to_vec(value);
            let client_id = ClientId::new("org.briarproject.briar.privategroup")
                .map_err(|error| BriarError::Internal(error.to_string()))?;
            let group = core
                .groups()
                .create_group(&client_id, 0, &descriptor)
                .map_err(map_sync)?;
            Ok(SharedGroupDescriptor {
                target: ShareTarget::PrivateGroup(*group.id()),
                name: name.clone(),
                salt: salt.clone(),
                creator,
            })
        }
    }
}

fn share_target_kind(target: ShareTarget) -> u8 {
    match target {
        ShareTarget::Blog(_) => 0,
        ShareTarget::Forum(_) => 1,
        ShareTarget::PrivateGroup(_) => 2,
    }
}

fn validate_feed_fields(url: &str, title: &str) -> Result<(), BriarError> {
    if url.is_empty() || url.len() > MAX_FEED_URL_LENGTH {
        return Err(BriarError::InvalidArgument(format!(
            "feed URL must be 1..={MAX_FEED_URL_LENGTH} UTF-8 bytes"
        )));
    }
    if title.len() > MAX_FEED_TITLE_LENGTH {
        return Err(BriarError::InvalidArgument(format!(
            "feed title must be at most {MAX_FEED_TITLE_LENGTH} UTF-8 bytes"
        )));
    }
    Ok(())
}

fn validate_content_type(content_type: &str) -> Result<(), BriarError> {
    if content_type.is_empty() || content_type.len() > MAX_ATTACHMENT_CONTENT_TYPE_LENGTH {
        return Err(BriarError::InvalidArgument(format!(
            "content type must be 1..={MAX_ATTACHMENT_CONTENT_TYPE_LENGTH} UTF-8 bytes"
        )));
    }
    if content_type.chars().any(|character| character.is_control()) {
        return Err(BriarError::InvalidArgument(
            "content type must not contain control characters".into(),
        ));
    }
    Ok(())
}

fn encode_attachment_descriptor(content_type: &str) -> Vec<u8> {
    bramble_bdf::to_vec(&Value::List(vec![
        Value::Int(ATTACHMENT_MESSAGE_TYPE),
        Value::String(content_type.to_owned()),
    ]))
}

fn encode_private_message_body(text: Option<&str>, attachments: &[AttachmentHeader]) -> Vec<u8> {
    let text = match text {
        Some(text) => Value::String(text.to_owned()),
        None => Value::Null,
    };
    let headers = attachments
        .iter()
        .map(|header| {
            Value::List(vec![
                Value::Raw(header.message_id.as_bytes().to_vec()),
                Value::String(header.content_type.clone()),
            ])
        })
        .collect();
    bramble_bdf::to_vec(&Value::List(vec![
        Value::Int(PRIVATE_MESSAGE_TYPE),
        text,
        Value::List(headers),
    ]))
}

enum DecodedBody {
    Message {
        text: String,
        attachments: Vec<AttachmentHeader>,
    },
    Attachment {
        content_type: String,
        descriptor_length: usize,
    },
}

fn decode_message_body(body: &[u8]) -> Result<DecodedBody, BriarError> {
    let first = bramble_bdf::Reader::new(body)
        .read_value()
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    if let Value::List(items) = &first {
        if matches!(items.first(), Some(Value::Int(ATTACHMENT_MESSAGE_TYPE)))
            && matches!(items.get(1), Some(Value::String(_)))
            && items.len() == 2
        {
            let Value::String(content_type) = &items[1] else {
                unreachable!()
            };
            validate_content_type(content_type)?;
            let descriptor_length = bramble_bdf::to_vec(&first).len();
            if descriptor_length > body.len() {
                return Err(BriarError::Storage(
                    "attachment descriptor is out of range".into(),
                ));
            }
            return Ok(DecodedBody::Attachment {
                content_type: content_type.clone(),
                descriptor_length,
            });
        }
    }

    let value = bramble_bdf::decode_exact(body)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    match value {
        Value::List(items) if items.len() == 1 => match &items[0] {
            Value::String(text) => Ok(DecodedBody::Message {
                text: text.clone(),
                attachments: Vec::new(),
            }),
            _ => Err(BriarError::Unsupported(
                "unsupported legacy message body".into(),
            )),
        },
        Value::List(items) if items.len() >= 2 => {
            if !matches!(items[0], Value::Int(PRIVATE_MESSAGE_TYPE)) {
                return Err(BriarError::Unsupported("unsupported message type".into()));
            }
            let text = match &items[1] {
                Value::String(text) => text.clone(),
                Value::Null => String::new(),
                _ => return Err(BriarError::Unsupported("unsupported message text".into())),
            };
            let attachments = match items.get(2) {
                Some(Value::List(headers)) => headers
                    .iter()
                    .map(parse_attachment_header)
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => {
                    return Err(BriarError::InvalidArgument(
                        "attachment headers must be a list".into(),
                    ))
                }
                None => Vec::new(),
            };
            if text.is_empty() && attachments.is_empty() {
                return Err(BriarError::InvalidArgument(
                    "message must have text or an attachment".into(),
                ));
            }
            Ok(DecodedBody::Message { text, attachments })
        }
        _ => Err(BriarError::Unsupported("unsupported message body".into())),
    }
}

fn parse_attachment_header(value: &Value) -> Result<AttachmentHeader, BriarError> {
    let Value::List(items) = value else {
        return Err(BriarError::InvalidArgument(
            "attachment header must be a list".into(),
        ));
    };
    if items.len() != 2 {
        return Err(BriarError::InvalidArgument(
            "attachment header must have two fields".into(),
        ));
    }
    let Value::Raw(id) = &items[0] else {
        return Err(BriarError::InvalidArgument(
            "attachment ID must be raw bytes".into(),
        ));
    };
    let message_id = ApiMessageId::from_slice(id)
        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
    let Value::String(content_type) = &items[1] else {
        return Err(BriarError::InvalidArgument(
            "attachment content type must be a string".into(),
        ));
    };
    validate_content_type(content_type)?;
    Ok(AttachmentHeader {
        message_id,
        content_type: content_type.clone(),
    })
}

fn validate_alias(alias: &Option<String>) -> Result<(), BriarError> {
    if let Some(alias) = alias {
        if alias.is_empty() || alias.len() > bramble_api::MAX_AUTHOR_NAME_LENGTH {
            return Err(BriarError::InvalidArgument(
                "alias must be 1..=50 UTF-8 bytes".into(),
            ));
        }
    }
    Ok(())
}

fn validate_author(core: &BrambleCore, author: &Author) -> Result<(), BriarError> {
    let expected = core
        .authors()
        .create_author(author.name(), *author.public_key())
        .map_err(map_identity)?;
    if author.format_version() != 1 || expected.id() != author.id() {
        return Err(BriarError::InvalidArgument(
            "author ID does not match name, format version, and public key".into(),
        ));
    }
    Ok(())
}

fn map_identity(error: IdentityError) -> BriarError {
    match error {
        IdentityError::InvalidName | IdentityError::InvalidId | IdentityError::KeyMismatch => {
            BriarError::InvalidArgument(error.to_string())
        }
        IdentityError::InvalidPublicKey => BriarError::InvalidArgument(error.to_string()),
        IdentityError::Crypto(error) => BriarError::Internal(error.to_string()),
    }
}

fn map_sync(error: bramble_sync::Error) -> BriarError {
    BriarError::Internal(error.to_string())
}

fn persist_accept_info(info: &AcceptInfo) -> PersistedAcceptInfo {
    PersistedAcceptInfo {
        ephemeral_public: *info.ephemeral_public.as_bytes(),
        accept_timestamp: info.accept_timestamp,
        transport_properties: Value::Dictionary(info.transport_properties.clone()),
    }
}

fn restore_accept_info(info: PersistedAcceptInfo) -> Result<AcceptInfo, BriarError> {
    let Value::Dictionary(transport_properties) = info.transport_properties else {
        return Err(BriarError::Storage(
            "introduction transport properties are not a dictionary".into(),
        ));
    };
    Ok(AcceptInfo {
        ephemeral_public: AgreementPublicKey::from_bytes(info.ephemeral_public),
        accept_timestamp: info.accept_timestamp,
        transport_properties,
    })
}

fn snapshot_state(state: &State, core: &BrambleCore) -> PersistedState {
    PersistedState {
        identity: PersistedIdentity {
            author: persist_author(state.identity.author()),
            signature_seed: state.identity.local_author().keypair().to_seed_bytes(),
            handshake_secret: state.identity.handshake_keypair().secret_key_bytes(),
            created_at: state.identity.created_at(),
        },
        contacts: state
            .contacts
            .values()
            .map(|record| PersistedContact {
                contact_id: record.contact.id.get(),
                author: persist_author(&record.contact.author),
                local_author_id: *record.contact.local_author_id.as_bytes(),
                alias: record.contact.alias.clone(),
                verified: record.contact.verified,
                added_at: record.contact.added_at,
                auto_delete_ms: record.contact.auto_delete_ms,
                group_id: *record.group.as_bytes(),
                messages: record
                    .messages
                    .iter()
                    .map(|stored| PersistedMessage {
                        id: *stored.message.id.as_bytes(),
                        group_id: *stored.message.group_id.as_bytes(),
                        contact_id: stored.message.contact_id.get(),
                        timestamp: stored.message.timestamp,
                        local: stored.message.local,
                        read: stored.message.read,
                        text: stored.message.text.clone(),
                        raw: core.messages().raw_message(&stored.sync_message),
                    })
                    .collect(),
                attachments: record
                    .attachments
                    .values()
                    .map(|stored| PersistedAttachment {
                        id: *stored.header.message_id.as_bytes(),
                        group_id: *stored.sync_message.group_id().as_bytes(),
                        contact_id: stored.contact_id.get(),
                        timestamp: stored.timestamp,
                        content_type: stored.header.content_type.clone(),
                        descriptor_length: stored.descriptor_length as u32,
                        raw: core.messages().raw_message(&stored.sync_message),
                    })
                    .collect(),
                sharing_raw: record
                    .sharing_messages
                    .iter()
                    .map(|message| core.messages().raw_message(message))
                    .collect(),
            })
            .collect(),
        blogs: state
            .blogs
            .values()
            .map(|record| PersistedBlog {
                id: *record.blog.id.as_bytes(),
                author: persist_author(&record.blog.author),
                rss_feed: record.blog.rss_feed,
                posts: record
                    .posts
                    .iter()
                    .map(|stored| PersistedBlogPost {
                        id: *stored.post.id.as_bytes(),
                        blog_id: *stored.post.blog_id.as_bytes(),
                        timestamp: stored.post.timestamp,
                        text: stored.post.text.clone(),
                        local: stored.post.local,
                        read: stored.post.read,
                        raw: core.messages().raw_message(&stored.sync_message),
                    })
                    .collect(),
                comments: record
                    .comments
                    .iter()
                    .map(|stored| PersistedBlogComment {
                        id: *stored.comment.id.as_bytes(),
                        blog_id: *stored.comment.blog_id.as_bytes(),
                        parent_id: *stored.comment.parent_id.as_bytes(),
                        timestamp: stored.comment.timestamp,
                        text: stored.comment.text.clone(),
                        local: stored.comment.local,
                        read: stored.comment.read,
                        raw: core.messages().raw_message(&stored.sync_message),
                    })
                    .collect(),
            })
            .collect(),
        forums: state
            .forums
            .values()
            .map(|record| PersistedForum {
                id: *record.forum.id.as_bytes(),
                name: record.forum.name.clone(),
                salt: record.forum.salt.clone(),
                posts: record
                    .posts
                    .iter()
                    .map(|stored| PersistedForumPost {
                        id: *stored.post.id.as_bytes(),
                        forum_id: *stored.post.forum_id.as_bytes(),
                        timestamp: stored.post.timestamp,
                        text: stored.post.text.clone(),
                        parent: stored.post.parent.map(|parent| *parent.as_bytes()),
                        local: stored.post.local,
                        read: stored.post.read,
                        raw: core.messages().raw_message(&stored.sync_message),
                    })
                    .collect(),
            })
            .collect(),
        avatars: state
            .avatars
            .iter()
            .map(|(author_id, avatar)| PersistedAvatar {
                author_id: *avatar.author_id.as_bytes(),
                content_type: avatar.content_type.clone(),
                data: avatar.data.clone(),
                version: avatar.version,
                raw: state
                    .avatar_messages
                    .get(author_id)
                    .map(|message| core.messages().raw_message(message)),
            })
            .collect(),
        feeds: state
            .feeds
            .values()
            .map(|record| PersistedFeed {
                id: record.feed.id.get(),
                url: record.feed.url.clone(),
                title: record.feed.title.clone(),
                blog_id: *record.feed.blog_id.as_bytes(),
                author: persist_author(&record.author),
                seed: record.seed,
                entries: record
                    .entries
                    .iter()
                    .map(|entry| PersistedFeedEntry {
                        id: entry.id.clone(),
                        feed_id: entry.feed_id.get(),
                        title: entry.title.clone(),
                        link: entry.link.clone(),
                        summary: entry.summary.clone(),
                        published: entry.published.clone(),
                    })
                    .collect(),
            })
            .collect(),
        private_groups: state
            .private_groups
            .values()
            .map(|record| PersistedPrivateGroup {
                id: *record.group.id.as_bytes(),
                name: record.group.name.clone(),
                salt: record.group.salt.clone(),
                creator: persist_author(&record.group.creator),
                members: record
                    .group
                    .members
                    .iter()
                    .map(|member| *member.as_bytes())
                    .collect(),
                messages: record
                    .messages
                    .iter()
                    .map(|stored| PersistedPrivateGroupMessage {
                        id: *stored.message.id.as_bytes(),
                        group_id: *stored.message.group_id.as_bytes(),
                        timestamp: stored.message.timestamp,
                        text: stored.message.text.clone(),
                        parent: stored.message.parent.map(|parent| *parent.as_bytes()),
                        local: stored.message.local,
                        raw: core.messages().raw_message(&stored.sync_message),
                    })
                    .collect(),
                joins: record
                    .joins
                    .iter()
                    .map(|join| core.messages().raw_message(join))
                    .collect(),
            })
            .collect(),
        introductions: state
            .introductions
            .values()
            .map(|introduction| PersistedIntroduction {
                id: introduction.id,
                introducer: *introduction.introducer.as_bytes(),
                first: *introduction.first.as_bytes(),
                second: *introduction.second.as_bytes(),
                message: introduction.message.clone(),
                status: match introduction.status {
                    IntroductionStatus::Pending => 0,
                    IntroductionStatus::Accepted => 1,
                    IntroductionStatus::Declined => 2,
                },
                timestamp: introduction.timestamp,
            })
            .collect(),
        introduction_sessions: state
            .introduction_sessions
            .values()
            .map(|session| PersistedIntroductionSession {
                session_id: session.session_id,
                introduction_id: session.introduction_id,
                role: match session.role {
                    IntroductionRole::Introducer => 0,
                    IntroductionRole::Introducee => 1,
                },
                state: match session.state {
                    IntroductionState::AwaitResponse => 0,
                    IntroductionState::AwaitAccept => 1,
                    IntroductionState::AwaitAuth => 2,
                    IntroductionState::AwaitActivate => 3,
                    IntroductionState::Complete => 4,
                    IntroductionState::Declined => 5,
                },
                introducer: *session.introducer.as_bytes(),
                local: *session.local.as_bytes(),
                remote: *session.remote.as_bytes(),
                remote_author: persist_author(&session.remote_author),
                contact_id: session.contact_id.get(),
                group_id: *session.group_id.as_bytes(),
                local_accept: session.local_accept.as_ref().map(persist_accept_info),
                remote_accept: session.remote_accept.as_ref().map(persist_accept_info),
                ephemeral_secret: session
                    .ephemeral
                    .as_ref()
                    .map(|keypair| keypair.secret_key_bytes()),
                master_key: session.master_key.as_ref().map(|key| *key.as_bytes()),
                mac_key: session.mac_key.as_ref().map(|key| *key.as_bytes()),
                local_messages: session
                    .local_messages
                    .iter()
                    .map(|message| core.messages().raw_message(message))
                    .collect(),
                remote_messages: session
                    .remote_messages
                    .iter()
                    .map(|message| core.messages().raw_message(message))
                    .collect(),
            })
            .collect(),
        shares: state
            .shares
            .values()
            .map(|share| PersistedShare {
                target_kind: share_target_kind(share.target),
                group_id: *share.target.group_id().as_bytes(),
                contact_id: share.contact_id.get(),
                timestamp: share.timestamp,
            })
            .collect(),
        sharing_invitations: state
            .sharing_invitations
            .values()
            .map(|invitation| PersistedSharingInvitation {
                id: *invitation.id.as_bytes(),
                contact_id: invitation.contact_id.get(),
                target_kind: share_target_kind(invitation.descriptor.target),
                group_id: *invitation.descriptor.target.group_id().as_bytes(),
                name: invitation.descriptor.name.clone(),
                salt: invitation.descriptor.salt.clone(),
                creator: persist_author(&invitation.descriptor.creator),
                inviter: *invitation.inviter.as_bytes(),
                timestamp: invitation.timestamp,
                status: match invitation.status {
                    SharingInvitationStatus::Pending => 0,
                    SharingInvitationStatus::Accepted => 1,
                    SharingInvitationStatus::Declined => 2,
                },
                creator_signature: invitation.creator_signature.clone(),
                invite_timestamp: invitation.invite_timestamp,
            })
            .collect(),
        sharing_states: state
            .sharing_states
            .iter()
            .map(
                |((kind, group_id, contact_id), state)| PersistedSharingState {
                    target_kind: *kind,
                    group_id: *group_id.as_bytes(),
                    contact_id: contact_id.get(),
                    state: match state {
                        SharingState::Start => 0,
                        SharingState::LocalInvited => 1,
                        SharingState::RemoteInvited => 2,
                        SharingState::Sharing => 3,
                        SharingState::LocalLeft => 4,
                        SharingState::RemoteHanging => 5,
                    },
                },
            )
            .collect(),
        next_feed_id: state.next_feed_id,
        next_introduction_id: state.next_introduction_id,
        next_contact_id: state.next_contact_id,
    }
}

fn persist_author(author: &Author) -> PersistedAuthor {
    PersistedAuthor {
        id: *author.id().as_bytes(),
        format_version: author.format_version(),
        name: author.name().to_owned(),
        public_key: *author.public_key().as_bytes(),
    }
}

fn restore_author(author: &PersistedAuthor) -> Result<Author, BriarError> {
    let public_key = SignaturePublicKey::from_bytes(author.public_key);
    Author::new(
        AuthorId::from_bytes(author.id),
        author.format_version,
        author.name.clone(),
        public_key,
    )
    .map_err(map_identity)
}

fn restore_identity(identity: &PersistedIdentity) -> Result<CoreIdentity, BriarError> {
    let author = restore_author(&identity.author)?;
    let keypair = SignatureKeyPair::from_seed(&identity.signature_seed);
    let local_author = LocalAuthor::new(author, keypair).map_err(map_identity)?;
    let handshake_keypair = AgreementKeyPair::from_secret(&identity.handshake_secret);
    Ok(CoreIdentity::new(
        local_author,
        handshake_keypair,
        identity.created_at,
    ))
}

fn restore_state(persisted: PersistedState, core: &BrambleCore) -> Result<State, BriarError> {
    let identity = restore_identity(&persisted.identity)?;
    let mut blogs = BTreeMap::new();
    for blog in persisted.blogs {
        let author = restore_author(&blog.author)?;
        let id = GroupId::from_bytes(blog.id);
        let mut posts = Vec::with_capacity(blog.posts.len());
        for post in blog.posts {
            let sync_message = core
                .messages()
                .create_message_from_raw(&post.raw)
                .map_err(map_sync)?;
            let post_id = bramble_sync::MessageId::from_bytes(post.id);
            if *sync_message.id() != post_id
                || *sync_message.group_id() != id
                || sync_message.timestamp() != post.timestamp
            {
                return Err(BriarError::Storage(
                    "persisted blog post does not match its raw bytes".into(),
                ));
            }
            let text = decode_and_verify_blog_post(
                core,
                sync_message.body(),
                id,
                post.timestamp,
                &author,
            )?;
            posts.push(StoredBlogPost {
                post: BlogPost {
                    id: post_id,
                    blog_id: id,
                    author: author.clone(),
                    timestamp: post.timestamp,
                    text,
                    local: post.local,
                    read: post.read,
                },
                sync_message,
            });
        }
        let mut comments = Vec::with_capacity(blog.comments.len());
        for comment in blog.comments {
            let sync_message = core
                .messages()
                .create_message_from_raw(&comment.raw)
                .map_err(map_sync)?;
            let comment_id = bramble_sync::MessageId::from_bytes(comment.id);
            let parent_id = bramble_sync::MessageId::from_bytes(comment.parent_id);
            if *sync_message.id() != comment_id
                || *sync_message.group_id() != id
                || sync_message.timestamp() != comment.timestamp
            {
                return Err(BriarError::Storage(
                    "persisted blog comment does not match its raw bytes".into(),
                ));
            }
            let (text, wire_parent) = decode_and_verify_blog_comment(
                core,
                sync_message.body(),
                id,
                comment.timestamp,
                &author,
            )?;
            if wire_parent != parent_id {
                return Err(BriarError::Storage(
                    "persisted blog comment parent does not match its signature".into(),
                ));
            }
            comments.push(StoredBlogComment {
                comment: BlogComment {
                    id: comment_id,
                    blog_id: id,
                    parent_id,
                    author: author.clone(),
                    timestamp: comment.timestamp,
                    text,
                    local: comment.local,
                    read: comment.read,
                },
                sync_message,
            });
        }
        blogs.insert(
            id,
            BlogRecord {
                blog: Blog {
                    id,
                    author,
                    rss_feed: blog.rss_feed,
                },
                posts,
                comments,
            },
        );
    }
    let mut forums = BTreeMap::new();
    for forum in persisted.forums {
        let id = GroupId::from_bytes(forum.id);
        let mut posts = Vec::with_capacity(forum.posts.len());
        for post in forum.posts {
            let sync_message = core
                .messages()
                .create_message_from_raw(&post.raw)
                .map_err(map_sync)?;
            let post_id = bramble_sync::MessageId::from_bytes(post.id);
            if *sync_message.id() != post_id
                || *sync_message.group_id() != id
                || sync_message.timestamp() != post.timestamp
            {
                return Err(BriarError::Storage(
                    "persisted forum post does not match its raw bytes".into(),
                ));
            }
            let author = state_identity_author(&persisted.identity)?;
            let (text, parent) = decode_and_verify_forum_post(
                core,
                sync_message.body(),
                id,
                post.timestamp,
                &author,
            )?;
            if text != post.text || parent.map(|parent| *parent.as_bytes()) != post.parent {
                return Err(BriarError::Storage(
                    "persisted forum post metadata does not match its body".into(),
                ));
            }
            posts.push(StoredForumPost {
                post: ForumPost {
                    id: post_id,
                    forum_id: id,
                    author: author.clone(),
                    timestamp: post.timestamp,
                    text,
                    parent,
                    local: post.local,
                    read: post.read,
                },
                sync_message,
            });
        }
        forums.insert(
            id,
            ForumRecord {
                forum: Forum {
                    id,
                    name: forum.name,
                    salt: forum.salt,
                },
                posts,
            },
        );
    }
    let mut avatars = BTreeMap::new();
    let mut avatar_messages = BTreeMap::new();
    for avatar in persisted.avatars {
        let author_id = AuthorId::from_bytes(avatar.author_id);
        if let Some(raw) = avatar.raw {
            let sync_message = core
                .messages()
                .create_message_from_raw(&raw)
                .map_err(map_sync)?;
            let expected_group = avatar_group_id(core, author_id)?;
            if *sync_message.group_id() != expected_group {
                return Err(BriarError::Storage(
                    "persisted avatar message has the wrong group".into(),
                ));
            }
            let (version, content_type, data) = decode_avatar_message(sync_message.body())?;
            if version != avatar.version
                || content_type != avatar.content_type
                || data != avatar.data
            {
                return Err(BriarError::Storage(
                    "persisted avatar does not match its raw message".into(),
                ));
            }
            avatar_messages.insert(author_id, sync_message);
        }
        avatars.insert(
            author_id,
            Avatar {
                author_id,
                content_type: avatar.content_type,
                data: avatar.data,
                version: avatar.version,
            },
        );
    }
    let mut feeds = BTreeMap::new();
    for feed in persisted.feeds {
        let id = FeedId::new(feed.id);
        let entries = feed
            .entries
            .into_iter()
            .map(|entry| FeedEntry {
                id: entry.id,
                feed_id: id,
                title: entry.title,
                link: entry.link,
                summary: entry.summary,
                published: entry.published,
            })
            .collect();
        let blog_id = GroupId::from_bytes(feed.blog_id);
        let author = restore_author(&feed.author)?;
        if !blogs.contains_key(&blog_id) {
            return Err(BriarError::Storage(
                "persisted feed references a missing blog".into(),
            ));
        }
        feeds.insert(
            id,
            FeedRecord {
                feed: Feed {
                    id,
                    url: feed.url,
                    title: feed.title,
                    blog_id,
                },
                author,
                seed: feed.seed,
                entries,
            },
        );
    }
    let mut private_groups = BTreeMap::new();
    for group in persisted.private_groups {
        let id = GroupId::from_bytes(group.id);
        let creator = restore_author(&group.creator)?;
        let mut members: BTreeSet<AuthorId> = group
            .members
            .into_iter()
            .map(AuthorId::from_bytes)
            .collect();
        members.insert(*creator.id());
        let mut joins = Vec::with_capacity(group.joins.len());
        for raw in group.joins {
            joins.push(
                core.messages()
                    .create_message_from_raw(&raw)
                    .map_err(map_sync)?,
            );
        }
        let mut messages = Vec::with_capacity(group.messages.len());
        for message in group.messages {
            let sync_message = core
                .messages()
                .create_message_from_raw(&message.raw)
                .map_err(map_sync)?;
            let message_id = bramble_sync::MessageId::from_bytes(message.id);
            if *sync_message.id() != message_id
                || *sync_message.group_id() != id
                || sync_message.timestamp() != message.timestamp
            {
                return Err(BriarError::Storage(
                    "persisted private group message does not match its raw bytes".into(),
                ));
            }
            let (author, text, parent) = decode_and_verify_private_group_message(
                core,
                sync_message.body(),
                id,
                message.timestamp,
            )?;
            if text != message.text || parent.map(|parent| *parent.as_bytes()) != message.parent {
                return Err(BriarError::Storage(
                    "persisted private group message metadata does not match its body".into(),
                ));
            }
            messages.push(StoredPrivateGroupMessage {
                message: PrivateGroupMessage {
                    id: message_id,
                    group_id: id,
                    author,
                    timestamp: message.timestamp,
                    text,
                    parent,
                    local: message.local,
                },
                sync_message,
            });
        }
        private_groups.insert(
            id,
            PrivateGroupRecord {
                group: PrivateGroup {
                    id,
                    name: group.name,
                    salt: group.salt,
                    creator,
                    members: members.into_iter().collect(),
                },
                messages,
                joins,
            },
        );
    }
    let mut sharing_states = BTreeMap::new();
    for state in persisted.sharing_states {
        let sharing_state = match state.state {
            0 => SharingState::Start,
            1 => SharingState::LocalInvited,
            2 => SharingState::RemoteInvited,
            3 => SharingState::Sharing,
            4 => SharingState::LocalLeft,
            5 => SharingState::RemoteHanging,
            _ => {
                return Err(BriarError::Storage(
                    "unknown persisted sharing state".into(),
                ))
            }
        };
        sharing_states.insert(
            (
                state.target_kind,
                GroupId::from_bytes(state.group_id),
                ContactId::new(state.contact_id),
            ),
            sharing_state,
        );
    }
    let mut introductions = BTreeMap::new();
    for introduction in persisted.introductions {
        let status = match introduction.status {
            0 => IntroductionStatus::Pending,
            1 => IntroductionStatus::Accepted,
            2 => IntroductionStatus::Declined,
            _ => {
                return Err(BriarError::Storage(
                    "unknown persisted introduction status".into(),
                ))
            }
        };
        introductions.insert(
            introduction.id,
            Introduction {
                id: introduction.id,
                introducer: AuthorId::from_bytes(introduction.introducer),
                first: AuthorId::from_bytes(introduction.first),
                second: AuthorId::from_bytes(introduction.second),
                message: introduction.message,
                status,
                timestamp: introduction.timestamp,
            },
        );
    }
    let mut sharing_invitations = BTreeMap::new();
    for invitation in persisted.sharing_invitations {
        let contact_id = ContactId::new(invitation.contact_id);
        let group_id = GroupId::from_bytes(invitation.group_id);
        let target = match invitation.target_kind {
            0 => ShareTarget::Blog(group_id),
            1 => ShareTarget::Forum(group_id),
            2 => ShareTarget::PrivateGroup(group_id),
            _ => {
                return Err(BriarError::Storage(
                    "unknown persisted sharing target kind".into(),
                ))
            }
        };
        let status = match invitation.status {
            0 => SharingInvitationStatus::Pending,
            1 => SharingInvitationStatus::Accepted,
            2 => SharingInvitationStatus::Declined,
            _ => {
                return Err(BriarError::Storage(
                    "unknown persisted sharing status".into(),
                ))
            }
        };
        let id = bramble_sync::MessageId::from_bytes(invitation.id);
        sharing_invitations.insert(
            id,
            SharingInvitation {
                id,
                contact_id,
                descriptor: SharedGroupDescriptor {
                    target,
                    name: invitation.name,
                    salt: invitation.salt,
                    creator: restore_author(&invitation.creator)?,
                },
                inviter: AuthorId::from_bytes(invitation.inviter),
                timestamp: invitation.timestamp,
                status,
                creator_signature: invitation.creator_signature,
                invite_timestamp: invitation.invite_timestamp,
            },
        );
    }
    let mut introduction_sessions = BTreeMap::new();
    for session in persisted.introduction_sessions {
        let local_accept = session.local_accept.map(restore_accept_info).transpose()?;
        let remote_accept = session.remote_accept.map(restore_accept_info).transpose()?;
        let remote_author = restore_author(&session.remote_author)?;
        let mut local_messages = Vec::with_capacity(session.local_messages.len());
        for raw in session.local_messages {
            local_messages.push(
                core.messages()
                    .create_message_from_raw(&raw)
                    .map_err(map_sync)?,
            );
        }
        let mut remote_messages = Vec::with_capacity(session.remote_messages.len());
        for raw in session.remote_messages {
            remote_messages.push(
                core.messages()
                    .create_message_from_raw(&raw)
                    .map_err(map_sync)?,
            );
        }
        let role = match session.role {
            0 => IntroductionRole::Introducer,
            1 => IntroductionRole::Introducee,
            _ => return Err(BriarError::Storage("invalid introduction role".into())),
        };
        let state = match session.state {
            0 => IntroductionState::AwaitResponse,
            1 => IntroductionState::AwaitAccept,
            2 => IntroductionState::AwaitAuth,
            3 => IntroductionState::AwaitActivate,
            4 => IntroductionState::Complete,
            5 => IntroductionState::Declined,
            _ => return Err(BriarError::Storage("invalid introduction state".into())),
        };
        introduction_sessions.insert(
            (session.session_id, session.contact_id),
            IntroductionSession {
                session_id: session.session_id,
                introduction_id: session.introduction_id,
                role,
                state,
                introducer: AuthorId::from_bytes(session.introducer),
                local: AuthorId::from_bytes(session.local),
                remote: AuthorId::from_bytes(session.remote),
                remote_author,
                contact_id: ContactId::new(session.contact_id),
                group_id: GroupId::from_bytes(session.group_id),
                local_accept,
                remote_accept,
                ephemeral: session
                    .ephemeral_secret
                    .map(|secret| AgreementKeyPair::from_secret(&secret)),
                master_key: session.master_key.map(bramble_crypto::SecretKey::new),
                mac_key: session.mac_key.map(bramble_crypto::SecretKey::new),
                local_messages,
                remote_messages,
            },
        );
    }
    let mut shares = BTreeMap::new();
    for share in persisted.shares {
        let contact_id = ContactId::new(share.contact_id);
        let group_id = GroupId::from_bytes(share.group_id);
        let target = match share.target_kind {
            0 => ShareTarget::Blog(group_id),
            1 => ShareTarget::Forum(group_id),
            2 => ShareTarget::PrivateGroup(group_id),
            _ => {
                return Err(BriarError::Storage(
                    "unknown persisted share target kind".into(),
                ))
            }
        };
        let share = Share {
            target,
            contact_id,
            timestamp: share.timestamp,
        };
        shares.insert((share_target_kind(target), group_id, contact_id), share);
    }
    let mut contacts = BTreeMap::new();
    for contact in persisted.contacts {
        let author = restore_author(&contact.author)?;
        let contact_dto = Contact {
            id: ContactId::new(contact.contact_id),
            author,
            local_author_id: AuthorId::from_bytes(contact.local_author_id),
            alias: contact.alias,
            verified: contact.verified,
            added_at: contact.added_at,
            auto_delete_ms: contact.auto_delete_ms,
        };
        let group = GroupId::from_bytes(contact.group_id);
        let mut messages = Vec::with_capacity(contact.messages.len());
        for message in contact.messages {
            let sync_message = core
                .messages()
                .create_message_from_raw(&message.raw)
                .map_err(map_sync)?;
            let id = bramble_sync::MessageId::from_bytes(message.id);
            if *sync_message.id() != id
                || *sync_message.group_id() != group
                || sync_message.timestamp() != message.timestamp
            {
                return Err(BriarError::Storage(
                    "persisted message does not match its raw bytes".into(),
                ));
            }
            let (text, attachments) = match decode_message_body(sync_message.body())? {
                DecodedBody::Message { text, attachments } => (text, attachments),
                DecodedBody::Attachment { .. } => {
                    return Err(BriarError::Storage(
                        "conversation message has an attachment body".into(),
                    ))
                }
            };
            messages.push(StoredMessage {
                message: ConversationMessage {
                    id,
                    contact_id: contact_dto.id,
                    group_id: group,
                    timestamp: message.timestamp,
                    local: message.local,
                    read: message.read,
                    text,
                    attachments,
                },
                sync_message,
            });
        }
        let mut sharing_messages = Vec::with_capacity(contact.sharing_raw.len());
        for raw in contact.sharing_raw {
            let message = core
                .messages()
                .create_message_from_raw(&raw)
                .map_err(map_sync)?;
            sharing_messages.push(message);
        }
        let mut attachments = BTreeMap::new();
        for attachment in contact.attachments {
            let sync_message = core
                .messages()
                .create_message_from_raw(&attachment.raw)
                .map_err(map_sync)?;
            let id = bramble_sync::MessageId::from_bytes(attachment.id);
            if *sync_message.id() != id
                || *sync_message.group_id() != group
                || sync_message.timestamp() != attachment.timestamp
            {
                return Err(BriarError::Storage(
                    "persisted attachment does not match its raw bytes".into(),
                ));
            }
            let (content_type, descriptor_length) = match decode_message_body(sync_message.body())?
            {
                DecodedBody::Attachment {
                    content_type,
                    descriptor_length,
                } => (content_type, descriptor_length),
                DecodedBody::Message { .. } => {
                    return Err(BriarError::Storage(
                        "attachment has a conversation message body".into(),
                    ))
                }
            };
            if content_type != attachment.content_type
                || descriptor_length != attachment.descriptor_length as usize
            {
                return Err(BriarError::Storage(
                    "persisted attachment metadata does not match its body".into(),
                ));
            }
            let header = AttachmentHeader {
                message_id: id,
                content_type,
            };
            attachments.insert(
                id,
                StoredAttachment {
                    header,
                    contact_id: contact_dto.id,
                    timestamp: attachment.timestamp,
                    descriptor_length,
                    sync_message,
                },
            );
        }
        contacts.insert(
            contact.contact_id,
            ContactRecord {
                contact: contact_dto,
                group,
                messages,
                attachments,
                sharing_messages,
            },
        );
    }
    Ok(State {
        identity,
        running: false,
        contacts,
        blogs,
        forums,
        avatars,
        avatar_messages,
        feeds,
        private_groups,
        introductions,
        introduction_sessions,
        shares,
        sharing_invitations,
        sharing_states,
        next_feed_id: persisted.next_feed_id,
        next_introduction_id: persisted.next_introduction_id,
        next_contact_id: persisted.next_contact_id,
        listeners: BTreeMap::new(),
        next_listener_id: 1,
    })
}

fn map_storage(error: StorageError) -> BriarError {
    BriarError::Storage(error.to_string())
}
