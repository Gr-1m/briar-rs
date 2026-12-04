//! UniFFI bindings for the platform-independent `briar-api` contract.
//!
//! UI code depends on the generated bindings for this crate, never on
//! `briar-core` or the protocol crates.
#![forbid(unsafe_code)]

uniffi::setup_scaffolding!();

use std::fmt;
use std::sync::{Arc, Mutex};

use bramble_api::identity::{Author, AuthorId};
use bramble_crypto::SignaturePublicKey;
use bramble_sync::{GroupId, MessageId};
use briar_api::{
    Attachment, AttachmentHeader, Avatar, Blog, BlogComment, BlogPost, BriarClient, BriarError,
    BriarEvent, Capabilities, Contact, ContactId, Conversation, ConversationMessage,
    EventListener as CoreEventListener, Feed, FeedEntry, FeedId, Forum, ForumPost, Introduction,
    IntroductionStatus, LocalIdentity, PrivateGroup, PrivateGroupMessage, Share, ShareTarget,
    SharingInvitation, SharingInvitationStatus, SharingState, Subscription,
};
use briar_core::InMemoryBriar;

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AuthorDto {
    pub id: Vec<u8>,
    pub format_version: u32,
    pub name: String,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct LocalIdentityDto {
    pub author: AuthorDto,
    pub created_at: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ContactDto {
    pub id: u32,
    pub author: AuthorDto,
    pub local_author_id: Vec<u8>,
    pub alias: Option<String>,
    pub verified: bool,
    pub added_at: u64,
    pub auto_delete_ms: Option<u64>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ConversationDto {
    pub contact_id: u32,
    pub group_id: Vec<u8>,
    pub last_message_at: Option<u64>,
    pub unread_count: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct BlogDto {
    pub id: Vec<u8>,
    pub author: AuthorDto,
    pub rss_feed: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct BlogPostDto {
    pub id: Vec<u8>,
    pub blog_id: Vec<u8>,
    pub author: AuthorDto,
    pub timestamp: u64,
    pub text: String,
    pub local: bool,
    pub read: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct BlogCommentDto {
    pub id: Vec<u8>,
    pub blog_id: Vec<u8>,
    pub parent_id: Vec<u8>,
    pub author: AuthorDto,
    pub timestamp: u64,
    pub text: Option<String>,
    pub local: bool,
    pub read: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SharingStateDto {
    Start,
    LocalInvited,
    RemoteInvited,
    Sharing,
    LocalLeft,
    RemoteHanging,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SharingInvitationStatusDto {
    Pending,
    Accepted,
    Declined,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SharedGroupDescriptorDto {
    pub target: ShareTargetDto,
    pub name: String,
    pub salt: Vec<u8>,
    pub creator: AuthorDto,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SharingInvitationDto {
    pub id: Vec<u8>,
    pub contact_id: u32,
    pub descriptor: SharedGroupDescriptorDto,
    pub inviter: Vec<u8>,
    pub timestamp: u64,
    pub status: SharingInvitationStatusDto,
    pub creator_signature: Option<Vec<u8>>,
    pub invite_timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ShareTargetDto {
    Blog(Vec<u8>),
    Forum(Vec<u8>),
    PrivateGroup(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ShareDto {
    pub target: ShareTargetDto,
    pub contact_id: u32,
    pub timestamp: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum IntroductionStatusDto {
    Pending,
    Accepted,
    Declined,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct IntroductionDto {
    pub id: u64,
    pub introducer: Vec<u8>,
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub message: String,
    pub status: IntroductionStatusDto,
    pub timestamp: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PrivateGroupDto {
    pub id: Vec<u8>,
    pub name: String,
    pub salt: Vec<u8>,
    pub creator: AuthorDto,
    pub members: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PrivateGroupMessageDto {
    pub id: Vec<u8>,
    pub group_id: Vec<u8>,
    pub author: AuthorDto,
    pub timestamp: u64,
    pub text: String,
    pub parent: Option<Vec<u8>>,
    pub local: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FeedDto {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub blog_id: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FeedEntryDto {
    pub id: String,
    pub feed_id: u64,
    pub title: String,
    pub link: Option<String>,
    pub summary: String,
    pub published: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AvatarDto {
    pub author_id: Vec<u8>,
    pub content_type: String,
    pub data: Vec<u8>,
    pub version: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ForumDto {
    pub id: Vec<u8>,
    pub name: String,
    pub salt: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ForumPostDto {
    pub id: Vec<u8>,
    pub forum_id: Vec<u8>,
    pub author: AuthorDto,
    pub timestamp: u64,
    pub text: String,
    pub parent: Option<Vec<u8>>,
    pub local: bool,
    pub read: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AttachmentHeaderDto {
    pub message_id: Vec<u8>,
    pub content_type: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AttachmentDto {
    pub header: AttachmentHeaderDto,
    pub contact_id: u32,
    pub timestamp: u64,
    pub size: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MessageDto {
    pub id: Vec<u8>,
    pub contact_id: u32,
    pub group_id: Vec<u8>,
    pub timestamp: u64,
    pub local: bool,
    pub read: bool,
    pub text: String,
    pub attachments: Vec<AttachmentHeaderDto>,
}

#[derive(Clone, Copy, Debug, uniffi::Record)]
pub struct CapabilitiesDto {
    pub messaging: bool,
    pub attachments: bool,
    pub blogs: bool,
    pub forums: bool,
    pub private_groups: bool,
    pub introductions: bool,
    pub avatars: bool,
    pub feeds: bool,
    pub sharing: bool,
    pub auto_delete: bool,
    pub persistence: bool,
}

#[derive(Clone, Debug, uniffi::Enum)]
pub enum FfiEvent {
    IdentityReady {
        identity: LocalIdentityDto,
    },
    ContactAdded {
        contact: ContactDto,
    },
    ContactRemoved {
        contact_id: u32,
    },
    ContactUpdated {
        contact: ContactDto,
    },
    ConversationMessageAdded {
        message: MessageDto,
    },
    ConversationMessageRead {
        contact_id: u32,
        message_id: Vec<u8>,
        read: bool,
    },
    ConversationMessageRemoved {
        contact_id: u32,
        message_id: Vec<u8>,
    },
    BlogPostAdded {
        post: BlogPostDto,
    },
    BlogCommentAdded {
        comment: BlogCommentDto,
    },
    ForumCreated {
        forum: ForumDto,
    },
    ForumPostAdded {
        post: ForumPostDto,
    },
    AvatarUpdated {
        avatar: AvatarDto,
    },
    FeedUpdated {
        feed: FeedDto,
    },
    PrivateGroupCreated {
        group: PrivateGroupDto,
    },
    PrivateGroupUpdated {
        group: PrivateGroupDto,
    },
    PrivateGroupMessageAdded {
        message: PrivateGroupMessageDto,
    },
    IntroductionCreated {
        introduction: IntroductionDto,
    },
    IntroductionUpdated {
        introduction: IntroductionDto,
    },
    ShareAdded {
        share: ShareDto,
    },
    ShareRemoved {
        share: ShareDto,
    },
    SharingInvitationReceived {
        invitation: SharingInvitationDto,
    },
    SharingInvitationUpdated {
        invitation: SharingInvitationDto,
    },
    CoreStarted,
    CoreStopped,
}

#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    InvalidArgument(String),
    NotRunning,
    AlreadyRunning,
    NotFound,
    Conflict(String),
    Unsupported(String),
    Storage(String),
    Internal(String),
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::NotRunning => f.write_str("client is not running"),
            Self::AlreadyRunning => f.write_str("client is already running"),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict(message) => write!(f, "conflict: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported: {message}"),
            Self::Storage(message) => write!(f, "storage error: {message}"),
            Self::Internal(message) => write!(f, "internal error: {message}"),
        }
    }
}

impl std::error::Error for FfiError {}

impl From<BriarError> for FfiError {
    fn from(error: BriarError) -> Self {
        match error {
            BriarError::InvalidArgument(message) => Self::InvalidArgument(message),
            BriarError::NotRunning => Self::NotRunning,
            BriarError::AlreadyRunning => Self::AlreadyRunning,
            BriarError::NotFound => Self::NotFound,
            BriarError::Conflict(message) => Self::Conflict(message),
            BriarError::Unsupported(message) => Self::Unsupported(message),
            BriarError::Storage(message) => Self::Storage(message),
            BriarError::Internal(message) => Self::Internal(message),
        }
    }
}

#[uniffi::export(foreign)]
pub trait FfiEventListener: Send + Sync {
    fn on_event(&self, event: FfiEvent);
}

struct ListenerBridge(Arc<dyn FfiEventListener>);

impl CoreEventListener for ListenerBridge {
    fn on_event(&self, event: &BriarEvent) {
        self.0.on_event(convert_event(event));
    }
}

#[derive(uniffi::Object)]
pub struct EventSubscription {
    inner: Mutex<Option<Subscription>>,
}

#[uniffi::export]
impl EventSubscription {
    pub fn unsubscribe(&self) {
        if let Some(subscription) = self
            .inner
            .lock()
            .expect("subscription lock poisoned")
            .take()
        {
            subscription.unsubscribe();
        }
    }
}

#[derive(uniffi::Object)]
pub struct BriarClientFfi {
    inner: Arc<dyn BriarClient>,
}

#[uniffi::export]
impl BriarClientFfi {
    #[uniffi::constructor]
    pub fn new_in_memory(name: String) -> Result<Arc<Self>, FfiError> {
        let client = InMemoryBriar::new(&name).map_err(FfiError::from)?;
        Ok(Arc::new(Self {
            inner: Arc::new(client),
        }))
    }

    #[uniffi::constructor]
    pub fn open(path: String, name: String, password: String) -> Result<Arc<Self>, FfiError> {
        let client = InMemoryBriar::open(path, &name, &password).map_err(FfiError::from)?;
        Ok(Arc::new(Self {
            inner: Arc::new(client),
        }))
    }

    #[uniffi::constructor]
    pub fn open_sqlcipher(
        path: String,
        name: String,
        password: String,
    ) -> Result<Arc<Self>, FfiError> {
        let client =
            InMemoryBriar::open_sqlcipher(path, &name, &password).map_err(FfiError::from)?;
        Ok(Arc::new(Self {
            inner: Arc::new(client),
        }))
    }

    pub fn start(&self) -> Result<(), FfiError> {
        self.inner.start().map_err(FfiError::from)
    }

    pub fn stop(&self) -> Result<(), FfiError> {
        self.inner.stop().map_err(FfiError::from)
    }

    pub fn is_running(&self) -> bool {
        self.inner.is_running()
    }

    pub fn capabilities(&self) -> CapabilitiesDto {
        convert_capabilities(self.inner.capabilities())
    }

    pub fn identity(&self) -> Result<LocalIdentityDto, FfiError> {
        self.inner
            .identity()
            .map(|identity| convert_identity(&identity))
            .map_err(FfiError::from)
    }

    pub fn contacts(&self) -> Result<Vec<ContactDto>, FfiError> {
        self.inner
            .contacts()
            .map(|contacts| contacts.iter().map(convert_contact).collect())
            .map_err(FfiError::from)
    }

    pub fn contact(&self, contact_id: u32) -> Result<ContactDto, FfiError> {
        self.inner
            .contact(ContactId::new(contact_id))
            .map(|contact| convert_contact(&contact))
            .map_err(FfiError::from)
    }

    pub fn add_contact(
        &self,
        author: AuthorDto,
        alias: Option<String>,
        verified: bool,
    ) -> Result<ContactDto, FfiError> {
        let author = convert_author_to_core(author)?;
        self.inner
            .add_contact(author, alias, verified)
            .map(|contact| convert_contact(&contact))
            .map_err(FfiError::from)
    }

    pub fn remove_contact(&self, contact_id: u32) -> Result<(), FfiError> {
        self.inner
            .remove_contact(ContactId::new(contact_id))
            .map_err(FfiError::from)
    }

    pub fn set_contact_alias(
        &self,
        contact_id: u32,
        alias: Option<String>,
    ) -> Result<ContactDto, FfiError> {
        self.inner
            .set_contact_alias(ContactId::new(contact_id), alias)
            .map(|contact| convert_contact(&contact))
            .map_err(FfiError::from)
    }

    pub fn set_contact_verified(
        &self,
        contact_id: u32,
        verified: bool,
    ) -> Result<ContactDto, FfiError> {
        self.inner
            .set_contact_verified(ContactId::new(contact_id), verified)
            .map(|contact| convert_contact(&contact))
            .map_err(FfiError::from)
    }

    pub fn set_auto_delete(
        &self,
        contact_id: u32,
        auto_delete_ms: Option<u64>,
    ) -> Result<ContactDto, FfiError> {
        self.inner
            .set_auto_delete(ContactId::new(contact_id), auto_delete_ms)
            .map(|contact| convert_contact(&contact))
            .map_err(FfiError::from)
    }

    pub fn conversations(&self) -> Result<Vec<ConversationDto>, FfiError> {
        self.inner
            .conversations()
            .map(|conversations| conversations.iter().map(convert_conversation).collect())
            .map_err(FfiError::from)
    }

    pub fn messages(&self, contact_id: u32) -> Result<Vec<MessageDto>, FfiError> {
        self.inner
            .messages(ContactId::new(contact_id))
            .map(|messages| messages.iter().map(convert_message).collect())
            .map_err(FfiError::from)
    }

    pub fn send_message(&self, contact_id: u32, text: String) -> Result<MessageDto, FfiError> {
        self.inner
            .send_message(ContactId::new(contact_id), &text)
            .map(|message| convert_message(&message))
            .map_err(FfiError::from)
    }

    pub fn add_attachment(
        &self,
        contact_id: u32,
        content_type: String,
        data: Vec<u8>,
    ) -> Result<AttachmentDto, FfiError> {
        self.inner
            .add_attachment(ContactId::new(contact_id), &content_type, &data)
            .map(|attachment| convert_attachment(&attachment))
            .map_err(FfiError::from)
    }

    pub fn attachment(&self, contact_id: u32, attachment_id: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        let attachment_id = convert_message_id(attachment_id)?;
        self.inner
            .attachment(ContactId::new(contact_id), attachment_id)
            .map_err(FfiError::from)
    }

    pub fn delete_attachment(
        &self,
        contact_id: u32,
        attachment_id: Vec<u8>,
    ) -> Result<(), FfiError> {
        let attachment_id = convert_message_id(attachment_id)?;
        self.inner
            .delete_attachment(ContactId::new(contact_id), attachment_id)
            .map_err(FfiError::from)
    }

    pub fn send_message_with_attachments(
        &self,
        contact_id: u32,
        text: Option<String>,
        attachment_ids: Vec<Vec<u8>>,
    ) -> Result<MessageDto, FfiError> {
        let mut ids = Vec::with_capacity(attachment_ids.len());
        for id in attachment_ids {
            ids.push(convert_message_id(id)?);
        }
        self.inner
            .send_message_with_attachments(ContactId::new(contact_id), text.as_deref(), &ids)
            .map(|message| convert_message(&message))
            .map_err(FfiError::from)
    }

    pub fn blogs(&self) -> Result<Vec<BlogDto>, FfiError> {
        self.inner
            .blogs()
            .map(|blogs| blogs.iter().map(convert_blog).collect())
            .map_err(FfiError::from)
    }

    pub fn blog(&self, blog_id: Vec<u8>) -> Result<BlogDto, FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        self.inner
            .blog(blog_id)
            .map(|blog| convert_blog(&blog))
            .map_err(FfiError::from)
    }

    pub fn create_blog_post(
        &self,
        blog_id: Vec<u8>,
        text: String,
    ) -> Result<BlogPostDto, FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        self.inner
            .create_blog_post(blog_id, &text)
            .map(|post| convert_blog_post(&post))
            .map_err(FfiError::from)
    }

    pub fn blog_posts(&self, blog_id: Vec<u8>) -> Result<Vec<BlogPostDto>, FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        self.inner
            .blog_posts(blog_id)
            .map(|posts| posts.iter().map(convert_blog_post).collect())
            .map_err(FfiError::from)
    }

    pub fn mark_blog_post_read(
        &self,
        blog_id: Vec<u8>,
        post_id: Vec<u8>,
        read: bool,
    ) -> Result<(), FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        let post_id = convert_message_id(post_id)?;
        self.inner
            .mark_blog_post_read(blog_id, post_id, read)
            .map_err(FfiError::from)
    }

    pub fn create_blog_comment(
        &self,
        blog_id: Vec<u8>,
        parent_id: Vec<u8>,
        text: String,
    ) -> Result<BlogCommentDto, FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        let parent_id = convert_message_id(parent_id)?;
        self.inner
            .create_blog_comment(blog_id, parent_id, &text)
            .map(|comment| convert_blog_comment(&comment))
            .map_err(FfiError::from)
    }

    pub fn blog_comments(&self, blog_id: Vec<u8>) -> Result<Vec<BlogCommentDto>, FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        self.inner
            .blog_comments(blog_id)
            .map(|comments| comments.iter().map(convert_blog_comment).collect())
            .map_err(FfiError::from)
    }

    pub fn mark_blog_comment_read(
        &self,
        blog_id: Vec<u8>,
        comment_id: Vec<u8>,
        read: bool,
    ) -> Result<(), FfiError> {
        let blog_id = convert_group_id(blog_id)?;
        let comment_id = convert_message_id(comment_id)?;
        self.inner
            .mark_blog_comment_read(blog_id, comment_id, read)
            .map_err(FfiError::from)
    }

    pub fn create_forum(&self, name: String) -> Result<ForumDto, FfiError> {
        self.inner
            .create_forum(&name)
            .map(|forum| convert_forum(&forum))
            .map_err(FfiError::from)
    }

    pub fn forums(&self) -> Result<Vec<ForumDto>, FfiError> {
        self.inner
            .forums()
            .map(|forums| forums.iter().map(convert_forum).collect())
            .map_err(FfiError::from)
    }

    pub fn forum(&self, forum_id: Vec<u8>) -> Result<ForumDto, FfiError> {
        let forum_id = convert_group_id(forum_id)?;
        self.inner
            .forum(forum_id)
            .map(|forum| convert_forum(&forum))
            .map_err(FfiError::from)
    }

    pub fn remove_forum(&self, forum_id: Vec<u8>) -> Result<(), FfiError> {
        let forum_id = convert_group_id(forum_id)?;
        self.inner.remove_forum(forum_id).map_err(FfiError::from)
    }

    pub fn create_forum_post(
        &self,
        forum_id: Vec<u8>,
        text: String,
        parent: Option<Vec<u8>>,
    ) -> Result<ForumPostDto, FfiError> {
        let forum_id = convert_group_id(forum_id)?;
        let parent = parent.map(convert_message_id).transpose()?;
        self.inner
            .create_forum_post(forum_id, &text, parent)
            .map(|post| convert_forum_post(&post))
            .map_err(FfiError::from)
    }

    pub fn forum_posts(&self, forum_id: Vec<u8>) -> Result<Vec<ForumPostDto>, FfiError> {
        let forum_id = convert_group_id(forum_id)?;
        self.inner
            .forum_posts(forum_id)
            .map(|posts| posts.iter().map(convert_forum_post).collect())
            .map_err(FfiError::from)
    }

    pub fn mark_forum_post_read(
        &self,
        forum_id: Vec<u8>,
        post_id: Vec<u8>,
        read: bool,
    ) -> Result<(), FfiError> {
        let forum_id = convert_group_id(forum_id)?;
        let post_id = convert_message_id(post_id)?;
        self.inner
            .mark_forum_post_read(forum_id, post_id, read)
            .map_err(FfiError::from)
    }

    pub fn set_avatar(&self, content_type: String, data: Vec<u8>) -> Result<AvatarDto, FfiError> {
        self.inner
            .set_avatar(&content_type, &data)
            .map(|avatar| convert_avatar(&avatar))
            .map_err(FfiError::from)
    }

    pub fn avatar(&self, author_id: Vec<u8>) -> Result<Option<AvatarDto>, FfiError> {
        let author_id = AuthorId::from_slice(&author_id)
            .map_err(|error| FfiError::InvalidArgument(error.to_string()))?;
        self.inner
            .avatar(author_id)
            .map(|avatar| avatar.as_ref().map(convert_avatar))
            .map_err(FfiError::from)
    }

    pub fn delete_avatar(&self) -> Result<(), FfiError> {
        self.inner.delete_avatar().map_err(FfiError::from)
    }

    pub fn add_feed(&self, url: String, title: String) -> Result<FeedDto, FfiError> {
        self.inner
            .add_feed(&url, &title)
            .map(|feed| convert_feed(&feed))
            .map_err(FfiError::from)
    }

    pub fn feeds(&self) -> Result<Vec<FeedDto>, FfiError> {
        self.inner
            .feeds()
            .map(|feeds| feeds.iter().map(convert_feed).collect())
            .map_err(FfiError::from)
    }

    pub fn remove_feed(&self, feed_id: u64) -> Result<(), FfiError> {
        self.inner
            .remove_feed(FeedId::new(feed_id))
            .map_err(FfiError::from)
    }

    pub fn refresh_feed(
        &self,
        feed_id: u64,
        document: String,
    ) -> Result<Vec<FeedEntryDto>, FfiError> {
        self.inner
            .refresh_feed(FeedId::new(feed_id), &document)
            .map(|entries| entries.iter().map(convert_feed_entry).collect())
            .map_err(FfiError::from)
    }

    pub fn feed_entries(&self, feed_id: u64) -> Result<Vec<FeedEntryDto>, FfiError> {
        self.inner
            .feed_entries(FeedId::new(feed_id))
            .map(|entries| entries.iter().map(convert_feed_entry).collect())
            .map_err(FfiError::from)
    }

    pub fn create_private_group(
        &self,
        name: String,
        member_ids: Vec<Vec<u8>>,
    ) -> Result<PrivateGroupDto, FfiError> {
        let members = member_ids
            .into_iter()
            .map(|id| {
                AuthorId::from_slice(&id)
                    .map_err(|error| FfiError::InvalidArgument(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.inner
            .create_private_group(&name, &members)
            .map(|group| convert_private_group(&group))
            .map_err(FfiError::from)
    }

    pub fn private_groups(&self) -> Result<Vec<PrivateGroupDto>, FfiError> {
        self.inner
            .private_groups()
            .map(|groups| groups.iter().map(convert_private_group).collect())
            .map_err(FfiError::from)
    }

    pub fn private_group(&self, group_id: Vec<u8>) -> Result<PrivateGroupDto, FfiError> {
        let group_id = convert_group_id(group_id)?;
        self.inner
            .private_group(group_id)
            .map(|group| convert_private_group(&group))
            .map_err(FfiError::from)
    }

    pub fn remove_private_group(&self, group_id: Vec<u8>) -> Result<(), FfiError> {
        let group_id = convert_group_id(group_id)?;
        self.inner
            .remove_private_group(group_id)
            .map_err(FfiError::from)
    }

    pub fn add_private_group_member(
        &self,
        group_id: Vec<u8>,
        member_id: Vec<u8>,
    ) -> Result<PrivateGroupDto, FfiError> {
        let group_id = convert_group_id(group_id)?;
        let member_id = AuthorId::from_slice(&member_id)
            .map_err(|error| FfiError::InvalidArgument(error.to_string()))?;
        self.inner
            .add_private_group_member(group_id, member_id)
            .map(|group| convert_private_group(&group))
            .map_err(FfiError::from)
    }

    pub fn remove_private_group_member(
        &self,
        group_id: Vec<u8>,
        member_id: Vec<u8>,
    ) -> Result<PrivateGroupDto, FfiError> {
        let group_id = convert_group_id(group_id)?;
        let member_id = AuthorId::from_slice(&member_id)
            .map_err(|error| FfiError::InvalidArgument(error.to_string()))?;
        self.inner
            .remove_private_group_member(group_id, member_id)
            .map(|group| convert_private_group(&group))
            .map_err(FfiError::from)
    }

    pub fn send_private_group_message(
        &self,
        group_id: Vec<u8>,
        text: String,
        parent: Option<Vec<u8>>,
    ) -> Result<PrivateGroupMessageDto, FfiError> {
        let group_id = convert_group_id(group_id)?;
        let parent = parent.map(convert_message_id).transpose()?;
        self.inner
            .send_private_group_message(group_id, &text, parent)
            .map(|message| convert_private_group_message(&message))
            .map_err(FfiError::from)
    }

    pub fn private_group_messages(
        &self,
        group_id: Vec<u8>,
    ) -> Result<Vec<PrivateGroupMessageDto>, FfiError> {
        let group_id = convert_group_id(group_id)?;
        self.inner
            .private_group_messages(group_id)
            .map(|messages| messages.iter().map(convert_private_group_message).collect())
            .map_err(FfiError::from)
    }

    pub fn create_introduction(
        &self,
        first: Vec<u8>,
        second: Vec<u8>,
        message: String,
    ) -> Result<IntroductionDto, FfiError> {
        let first = AuthorId::from_slice(&first)
            .map_err(|error| FfiError::InvalidArgument(error.to_string()))?;
        let second = AuthorId::from_slice(&second)
            .map_err(|error| FfiError::InvalidArgument(error.to_string()))?;
        self.inner
            .create_introduction(first, second, &message)
            .map(|introduction| convert_introduction(&introduction))
            .map_err(FfiError::from)
    }

    pub fn introductions(&self) -> Result<Vec<IntroductionDto>, FfiError> {
        self.inner
            .introductions()
            .map(|introductions| introductions.iter().map(convert_introduction).collect())
            .map_err(FfiError::from)
    }

    pub fn introduction(&self, introduction_id: u64) -> Result<IntroductionDto, FfiError> {
        self.inner
            .introduction(introduction_id)
            .map(|introduction| convert_introduction(&introduction))
            .map_err(FfiError::from)
    }

    pub fn respond_to_introduction(
        &self,
        introduction_id: u64,
        accept: bool,
    ) -> Result<IntroductionDto, FfiError> {
        self.inner
            .respond_to_introduction(introduction_id, accept)
            .map(|introduction| convert_introduction(&introduction))
            .map_err(FfiError::from)
    }

    pub fn remove_introduction(&self, introduction_id: u64) -> Result<(), FfiError> {
        self.inner
            .remove_introduction(introduction_id)
            .map_err(FfiError::from)
    }

    pub fn share_with_contact(
        &self,
        contact_id: u32,
        target: ShareTargetDto,
    ) -> Result<ShareDto, FfiError> {
        let target = convert_share_target(target)?;
        self.inner
            .share_with_contact(ContactId::new(contact_id), target)
            .map(|share| convert_share(&share))
            .map_err(FfiError::from)
    }

    pub fn shares(&self) -> Result<Vec<ShareDto>, FfiError> {
        self.inner
            .shares()
            .map(|shares| shares.iter().map(convert_share).collect())
            .map_err(FfiError::from)
    }

    pub fn shares_for_contact(&self, contact_id: u32) -> Result<Vec<ShareDto>, FfiError> {
        self.inner
            .shares_for_contact(ContactId::new(contact_id))
            .map(|shares| shares.iter().map(convert_share).collect())
            .map_err(FfiError::from)
    }

    pub fn remove_share(&self, contact_id: u32, target: ShareTargetDto) -> Result<(), FfiError> {
        let target = convert_share_target(target)?;
        self.inner
            .remove_share(ContactId::new(contact_id), target)
            .map_err(FfiError::from)
    }

    pub fn sharing_state(
        &self,
        contact_id: u32,
        target: ShareTargetDto,
    ) -> Result<SharingStateDto, FfiError> {
        let target = convert_share_target(target)?;
        self.inner
            .sharing_state(ContactId::new(contact_id), target)
            .map(|state| match state {
                SharingState::Start => SharingStateDto::Start,
                SharingState::LocalInvited => SharingStateDto::LocalInvited,
                SharingState::RemoteInvited => SharingStateDto::RemoteInvited,
                SharingState::Sharing => SharingStateDto::Sharing,
                SharingState::LocalLeft => SharingStateDto::LocalLeft,
                SharingState::RemoteHanging => SharingStateDto::RemoteHanging,
            })
            .map_err(FfiError::from)
    }

    pub fn sharing_invitations(&self) -> Result<Vec<SharingInvitationDto>, FfiError> {
        self.inner
            .sharing_invitations()
            .map(|invitations| invitations.iter().map(convert_sharing_invitation).collect())
            .map_err(FfiError::from)
    }

    pub fn respond_to_sharing_invitation(
        &self,
        invitation_id: Vec<u8>,
        accept: bool,
    ) -> Result<SharingInvitationDto, FfiError> {
        let invitation_id = convert_message_id(invitation_id)?;
        self.inner
            .respond_to_sharing_invitation(invitation_id, accept)
            .map(|invitation| convert_sharing_invitation(&invitation))
            .map_err(FfiError::from)
    }

    pub fn mark_read(
        &self,
        contact_id: u32,
        message_id: Vec<u8>,
        read: bool,
    ) -> Result<(), FfiError> {
        let message_id = convert_message_id(message_id)?;
        self.inner
            .mark_read(ContactId::new(contact_id), message_id, read)
            .map_err(FfiError::from)
    }

    pub fn subscribe(&self, listener: Arc<dyn FfiEventListener>) -> Arc<EventSubscription> {
        let bridge = Arc::new(ListenerBridge(listener));
        let subscription = self.inner.subscribe(bridge);
        Arc::new(EventSubscription {
            inner: Mutex::new(Some(subscription)),
        })
    }
}

fn convert_author(author: &Author) -> AuthorDto {
    AuthorDto {
        id: author.id().as_bytes().to_vec(),
        format_version: author.format_version(),
        name: author.name().to_owned(),
        public_key: author.public_key().as_bytes().to_vec(),
    }
}

fn convert_author_to_core(author: AuthorDto) -> Result<Author, FfiError> {
    let id = AuthorId::from_slice(&author.id)
        .map_err(|error| FfiError::InvalidArgument(error.to_string()))?;
    let public_key: [u8; 32] = author
        .public_key
        .try_into()
        .map_err(|_| FfiError::InvalidArgument("public key must be 32 bytes".into()))?;
    Author::new(
        id,
        author.format_version,
        author.name,
        SignaturePublicKey::from_bytes(public_key),
    )
    .map_err(|error| FfiError::InvalidArgument(error.to_string()))
}

fn convert_identity(identity: &LocalIdentity) -> LocalIdentityDto {
    LocalIdentityDto {
        author: convert_author(&identity.author),
        created_at: identity.created_at,
    }
}

fn convert_contact(contact: &Contact) -> ContactDto {
    ContactDto {
        id: contact.id.get(),
        author: convert_author(&contact.author),
        local_author_id: contact.local_author_id.as_bytes().to_vec(),
        alias: contact.alias.clone(),
        verified: contact.verified,
        added_at: contact.added_at,
        auto_delete_ms: contact.auto_delete_ms,
    }
}

fn convert_conversation(conversation: &Conversation) -> ConversationDto {
    ConversationDto {
        contact_id: conversation.contact_id.get(),
        group_id: conversation.group_id.as_bytes().to_vec(),
        last_message_at: conversation.last_message_at,
        unread_count: conversation.unread_count,
    }
}

fn convert_message(message: &ConversationMessage) -> MessageDto {
    MessageDto {
        id: message.id.as_bytes().to_vec(),
        contact_id: message.contact_id.get(),
        group_id: message.group_id.as_bytes().to_vec(),
        timestamp: message.timestamp,
        local: message.local,
        read: message.read,
        text: message.text.clone(),
        attachments: message
            .attachments
            .iter()
            .map(convert_attachment_header)
            .collect(),
    }
}

fn convert_attachment_header(header: &AttachmentHeader) -> AttachmentHeaderDto {
    AttachmentHeaderDto {
        message_id: header.message_id.as_bytes().to_vec(),
        content_type: header.content_type.clone(),
    }
}

fn convert_attachment(attachment: &Attachment) -> AttachmentDto {
    AttachmentDto {
        header: convert_attachment_header(&attachment.header),
        contact_id: attachment.contact_id.get(),
        timestamp: attachment.timestamp,
        size: attachment.size,
    }
}

fn convert_group_id(bytes: Vec<u8>) -> Result<GroupId, FfiError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FfiError::InvalidArgument("group ID must be 32 bytes".into()))?;
    Ok(GroupId::from_bytes(bytes))
}

fn convert_message_id(bytes: Vec<u8>) -> Result<MessageId, FfiError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FfiError::InvalidArgument("message ID must be 32 bytes".into()))?;
    Ok(MessageId::from_bytes(bytes))
}

fn convert_sharing_invitation(invitation: &SharingInvitation) -> SharingInvitationDto {
    SharingInvitationDto {
        id: invitation.id.as_bytes().to_vec(),
        contact_id: invitation.contact_id.get(),
        descriptor: SharedGroupDescriptorDto {
            target: convert_share_target_to_dto(invitation.descriptor.target),
            name: invitation.descriptor.name.clone(),
            salt: invitation.descriptor.salt.clone(),
            creator: convert_author(&invitation.descriptor.creator),
        },
        inviter: invitation.inviter.as_bytes().to_vec(),
        timestamp: invitation.timestamp,
        status: match invitation.status {
            SharingInvitationStatus::Pending => SharingInvitationStatusDto::Pending,
            SharingInvitationStatus::Accepted => SharingInvitationStatusDto::Accepted,
            SharingInvitationStatus::Declined => SharingInvitationStatusDto::Declined,
        },
        creator_signature: invitation.creator_signature.clone(),
        invite_timestamp: invitation.invite_timestamp,
    }
}

fn convert_share_target(target: ShareTargetDto) -> Result<ShareTarget, FfiError> {
    Ok(match target {
        ShareTargetDto::Blog(id) => ShareTarget::Blog(convert_group_id(id)?),
        ShareTargetDto::Forum(id) => ShareTarget::Forum(convert_group_id(id)?),
        ShareTargetDto::PrivateGroup(id) => ShareTarget::PrivateGroup(convert_group_id(id)?),
    })
}

fn convert_share_target_to_dto(target: ShareTarget) -> ShareTargetDto {
    match target {
        ShareTarget::Blog(id) => ShareTargetDto::Blog(id.as_bytes().to_vec()),
        ShareTarget::Forum(id) => ShareTargetDto::Forum(id.as_bytes().to_vec()),
        ShareTarget::PrivateGroup(id) => ShareTargetDto::PrivateGroup(id.as_bytes().to_vec()),
    }
}

fn convert_share(share: &Share) -> ShareDto {
    ShareDto {
        target: convert_share_target_to_dto(share.target),
        contact_id: share.contact_id.get(),
        timestamp: share.timestamp,
    }
}

fn convert_introduction(introduction: &Introduction) -> IntroductionDto {
    IntroductionDto {
        id: introduction.id,
        introducer: introduction.introducer.as_bytes().to_vec(),
        first: introduction.first.as_bytes().to_vec(),
        second: introduction.second.as_bytes().to_vec(),
        message: introduction.message.clone(),
        status: match introduction.status {
            IntroductionStatus::Pending => IntroductionStatusDto::Pending,
            IntroductionStatus::Accepted => IntroductionStatusDto::Accepted,
            IntroductionStatus::Declined => IntroductionStatusDto::Declined,
        },
        timestamp: introduction.timestamp,
    }
}

fn convert_private_group(group: &PrivateGroup) -> PrivateGroupDto {
    PrivateGroupDto {
        id: group.id.as_bytes().to_vec(),
        name: group.name.clone(),
        salt: group.salt.clone(),
        creator: convert_author(&group.creator),
        members: group
            .members
            .iter()
            .map(|member| member.as_bytes().to_vec())
            .collect(),
    }
}

fn convert_private_group_message(message: &PrivateGroupMessage) -> PrivateGroupMessageDto {
    PrivateGroupMessageDto {
        id: message.id.as_bytes().to_vec(),
        group_id: message.group_id.as_bytes().to_vec(),
        author: convert_author(&message.author),
        timestamp: message.timestamp,
        text: message.text.clone(),
        parent: message.parent.map(|parent| parent.as_bytes().to_vec()),
        local: message.local,
    }
}

fn convert_feed(feed: &Feed) -> FeedDto {
    FeedDto {
        id: feed.id.get(),
        url: feed.url.clone(),
        title: feed.title.clone(),
        blog_id: feed.blog_id.as_bytes().to_vec(),
    }
}

fn convert_feed_entry(entry: &FeedEntry) -> FeedEntryDto {
    FeedEntryDto {
        id: entry.id.clone(),
        feed_id: entry.feed_id.get(),
        title: entry.title.clone(),
        link: entry.link.clone(),
        summary: entry.summary.clone(),
        published: entry.published.clone(),
    }
}

fn convert_avatar(avatar: &Avatar) -> AvatarDto {
    AvatarDto {
        author_id: avatar.author_id.as_bytes().to_vec(),
        content_type: avatar.content_type.clone(),
        data: avatar.data.clone(),
        version: avatar.version,
    }
}

fn convert_forum(forum: &Forum) -> ForumDto {
    ForumDto {
        id: forum.id.as_bytes().to_vec(),
        name: forum.name.clone(),
        salt: forum.salt.clone(),
    }
}

fn convert_forum_post(post: &ForumPost) -> ForumPostDto {
    ForumPostDto {
        id: post.id.as_bytes().to_vec(),
        forum_id: post.forum_id.as_bytes().to_vec(),
        author: convert_author(&post.author),
        timestamp: post.timestamp,
        text: post.text.clone(),
        parent: post.parent.map(|parent| parent.as_bytes().to_vec()),
        local: post.local,
        read: post.read,
    }
}

fn convert_blog(blog: &Blog) -> BlogDto {
    BlogDto {
        id: blog.id.as_bytes().to_vec(),
        author: convert_author(&blog.author),
        rss_feed: blog.rss_feed,
    }
}

fn convert_blog_post(post: &BlogPost) -> BlogPostDto {
    BlogPostDto {
        id: post.id.as_bytes().to_vec(),
        blog_id: post.blog_id.as_bytes().to_vec(),
        author: convert_author(&post.author),
        timestamp: post.timestamp,
        text: post.text.clone(),
        local: post.local,
        read: post.read,
    }
}

fn convert_blog_comment(comment: &BlogComment) -> BlogCommentDto {
    BlogCommentDto {
        id: comment.id.as_bytes().to_vec(),
        blog_id: comment.blog_id.as_bytes().to_vec(),
        parent_id: comment.parent_id.as_bytes().to_vec(),
        author: convert_author(&comment.author),
        timestamp: comment.timestamp,
        text: comment.text.clone(),
        local: comment.local,
        read: comment.read,
    }
}

fn convert_capabilities(capabilities: Capabilities) -> CapabilitiesDto {
    CapabilitiesDto {
        messaging: capabilities.messaging,
        attachments: capabilities.attachments,
        blogs: capabilities.blogs,
        forums: capabilities.forums,
        private_groups: capabilities.private_groups,
        introductions: capabilities.introductions,
        avatars: capabilities.avatars,
        feeds: capabilities.feeds,
        sharing: capabilities.sharing,
        auto_delete: capabilities.auto_delete,
        persistence: capabilities.persistence,
    }
}

fn convert_event(event: &BriarEvent) -> FfiEvent {
    match event {
        BriarEvent::IdentityReady(identity) => FfiEvent::IdentityReady {
            identity: convert_identity(identity),
        },
        BriarEvent::ContactAdded(contact) => FfiEvent::ContactAdded {
            contact: convert_contact(contact),
        },
        BriarEvent::ContactRemoved(contact_id) => FfiEvent::ContactRemoved {
            contact_id: contact_id.get(),
        },
        BriarEvent::ContactUpdated(contact) => FfiEvent::ContactUpdated {
            contact: convert_contact(contact),
        },
        BriarEvent::ConversationMessageAdded(message) => FfiEvent::ConversationMessageAdded {
            message: convert_message(message),
        },
        BriarEvent::ConversationMessageRead {
            contact_id,
            message_id,
            read,
        } => FfiEvent::ConversationMessageRead {
            contact_id: contact_id.get(),
            message_id: message_id.as_bytes().to_vec(),
            read: *read,
        },
        BriarEvent::ConversationMessageRemoved {
            contact_id,
            message_id,
        } => FfiEvent::ConversationMessageRemoved {
            contact_id: contact_id.get(),
            message_id: message_id.as_bytes().to_vec(),
        },
        BriarEvent::BlogPostAdded(post) => FfiEvent::BlogPostAdded {
            post: convert_blog_post(post),
        },
        BriarEvent::BlogCommentAdded(comment) => FfiEvent::BlogCommentAdded {
            comment: convert_blog_comment(comment),
        },
        BriarEvent::ForumCreated(forum) => FfiEvent::ForumCreated {
            forum: convert_forum(forum),
        },
        BriarEvent::ForumPostAdded(post) => FfiEvent::ForumPostAdded {
            post: convert_forum_post(post),
        },
        BriarEvent::AvatarUpdated(avatar) => FfiEvent::AvatarUpdated {
            avatar: convert_avatar(avatar),
        },
        BriarEvent::FeedUpdated(feed) => FfiEvent::FeedUpdated {
            feed: convert_feed(feed),
        },
        BriarEvent::PrivateGroupCreated(group) => FfiEvent::PrivateGroupCreated {
            group: convert_private_group(group),
        },
        BriarEvent::PrivateGroupUpdated(group) => FfiEvent::PrivateGroupUpdated {
            group: convert_private_group(group),
        },
        BriarEvent::PrivateGroupMessageAdded(message) => FfiEvent::PrivateGroupMessageAdded {
            message: convert_private_group_message(message),
        },
        BriarEvent::IntroductionCreated(introduction) => FfiEvent::IntroductionCreated {
            introduction: convert_introduction(introduction),
        },
        BriarEvent::IntroductionUpdated(introduction) => FfiEvent::IntroductionUpdated {
            introduction: convert_introduction(introduction),
        },
        BriarEvent::ShareAdded(share) => FfiEvent::ShareAdded {
            share: convert_share(share),
        },
        BriarEvent::ShareRemoved(share) => FfiEvent::ShareRemoved {
            share: convert_share(share),
        },
        BriarEvent::SharingInvitationReceived(invitation) => FfiEvent::SharingInvitationReceived {
            invitation: convert_sharing_invitation(invitation),
        },
        BriarEvent::SharingInvitationUpdated(invitation) => FfiEvent::SharingInvitationUpdated {
            invitation: convert_sharing_invitation(invitation),
        },
        BriarEvent::CoreStarted => FfiEvent::CoreStarted,
        BriarEvent::CoreStopped => FfiEvent::CoreStopped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counter(AtomicUsize);

    impl FfiEventListener for Counter {
        fn on_event(&self, _event: FfiEvent) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn ffi_contract_lifecycle() {
        let client = BriarClientFfi::new_in_memory("alice".into()).unwrap();
        assert!(!client.is_running());
        assert_eq!(client.identity().unwrap().author.name, "alice");
        assert!(client.capabilities().messaging);
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let _subscription = client.subscribe(counter.clone());
        client.start().unwrap();
        assert!(client.is_running());
        assert_eq!(counter.0.load(Ordering::SeqCst), 2); // IdentityReady + CoreStarted
        client.stop().unwrap();
        assert_eq!(counter.0.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn ffi_rejects_short_ids() {
        let client = BriarClientFfi::new_in_memory("alice".into()).unwrap();
        assert!(matches!(
            client.mark_read(1, vec![0; 31], true),
            Err(FfiError::InvalidArgument(_))
        ));
    }
}
