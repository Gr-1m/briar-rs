use bramble_api::identity::{Author, AuthorId};
use bramble_sync::{GroupId, MessageId};

/// Version of the UI-facing contract.
pub const API_VERSION: u32 = 1;
pub const MAX_PRIVATE_MESSAGE_TEXT_LENGTH: usize = 32 * 1024 - 2048;
pub const MAX_ATTACHMENT_CONTENT_TYPE_LENGTH: usize = 80;
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 10;
pub const MAX_BLOG_POST_TEXT_LENGTH: usize = 32 * 1024 - 1024;
pub const MAX_BLOG_COMMENT_TEXT_LENGTH: usize = MAX_BLOG_POST_TEXT_LENGTH;
pub const MAX_FORUM_NAME_LENGTH: usize = 100;
pub const FORUM_SALT_LENGTH: usize = 32;
pub const MAX_FORUM_POST_TEXT_LENGTH: usize = 32 * 1024 - 1024;
pub const MAX_AVATAR_CONTENT_TYPE_LENGTH: usize = 80;
/// One avatar must fit in a single Briar sync message body.
pub const MAX_AVATAR_SIZE: usize = bramble_sync::MAX_MESSAGE_BODY_LENGTH - 1024;
pub const MAX_FEED_URL_LENGTH: usize = 2048;
pub const MAX_FEED_TITLE_LENGTH: usize = 256;
pub const MAX_FEED_ENTRIES: usize = 4096;
pub const MAX_PRIVATE_GROUP_NAME_LENGTH: usize = 100;
pub const PRIVATE_GROUP_SALT_LENGTH: usize = 32;
pub const MAX_PRIVATE_GROUP_POST_TEXT_LENGTH: usize = 32 * 1024 - 1024;
pub const MAX_INTRODUCTION_MESSAGE_LENGTH: usize = 32 * 1024 - 1024;

/// A local, platform-independent contact identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContactId(u32);

impl ContactId {
    pub fn new(value: u32) -> Self {
        Self(value)
    }

    pub fn get(&self) -> u32 {
        self.0
    }
}

/// Feature support advertised by the client core. UIs can gate optional
/// surfaces without changing the command/event contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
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

/// The public part of the local identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalIdentity {
    pub author: Author,
    pub created_at: u64,
}

/// A contact as exposed to a UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub id: ContactId,
    pub author: Author,
    pub local_author_id: AuthorId,
    pub alias: Option<String>,
    pub verified: bool,
    pub added_at: u64,
    /// Message retention in milliseconds; `None` disables auto-delete.
    pub auto_delete_ms: Option<u64>,
}

/// A private conversation with a contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub contact_id: ContactId,
    pub group_id: GroupId,
    pub last_message_at: Option<u64>,
    pub unread_count: u32,
}

/// A blog owned by one author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blog {
    pub id: GroupId,
    pub author: Author,
    pub rss_feed: bool,
}

/// A signed blog post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlogPost {
    pub id: MessageId,
    pub blog_id: GroupId,
    pub author: Author,
    pub timestamp: u64,
    pub text: String,
    pub local: bool,
    pub read: bool,
}

/// A signed comment on a blog post or another comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlogComment {
    pub id: MessageId,
    pub blog_id: GroupId,
    pub parent_id: MessageId,
    pub author: Author,
    pub timestamp: u64,
    /// `None` represents a comment with no text, matching Briar's optional
    /// comment field.
    pub text: Option<String>,
    pub local: bool,
    pub read: bool,
}

/// A forum shared by its members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forum {
    pub id: GroupId,
    pub name: String,
    pub salt: Vec<u8>,
}

/// A signed forum post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForumPost {
    pub id: MessageId,
    pub forum_id: GroupId,
    pub author: Author,
    pub timestamp: u64,
    pub text: String,
    pub parent: Option<MessageId>,
    pub local: bool,
    pub read: bool,
}

/// A profile image for one author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Avatar {
    pub author_id: AuthorId,
    pub content_type: String,
    pub data: Vec<u8>,
    pub version: u64,
}

/// A private group with creator, salt, and member IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateGroup {
    pub id: GroupId,
    pub name: String,
    pub salt: Vec<u8>,
    pub creator: Author,
    pub members: Vec<AuthorId>,
}

/// A signed private-group post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateGroupMessage {
    pub id: MessageId,
    pub group_id: GroupId,
    pub author: Author,
    pub timestamp: u64,
    pub text: String,
    pub parent: Option<MessageId>,
    pub local: bool,
}

/// Status of a locally modelled introduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntroductionStatus {
    Pending,
    Accepted,
    Declined,
}

/// An introduction of two contacts by the local author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Introduction {
    pub id: u64,
    pub introducer: AuthorId,
    pub first: AuthorId,
    pub second: AuthorId,
    pub message: String,
    pub status: IntroductionStatus,
    pub timestamp: u64,
}

/// The shareable group types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareTarget {
    Blog(GroupId),
    Forum(GroupId),
    PrivateGroup(GroupId),
}

impl ShareTarget {
    pub fn group_id(&self) -> GroupId {
        match self {
            Self::Blog(id) | Self::Forum(id) | Self::PrivateGroup(id) => *id,
        }
    }
}

/// Status of a sharing invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharingInvitationStatus {
    Pending,
    Accepted,
    Declined,
}

/// A group descriptor carried by a sharing invitation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedGroupDescriptor {
    pub target: ShareTarget,
    pub name: String,
    pub salt: Vec<u8>,
    pub creator: Author,
}

/// A sharing invitation received from a contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharingInvitation {
    pub id: MessageId,
    pub contact_id: ContactId,
    pub descriptor: SharedGroupDescriptor,
    pub inviter: AuthorId,
    pub timestamp: u64,
    pub status: SharingInvitationStatus,
    /// Private-group creator signature over the invite token.
    pub creator_signature: Option<Vec<u8>>,
    pub invite_timestamp: u64,
}

/// Java-compatible sharing session state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharingState {
    Start,
    LocalInvited,
    RemoteInvited,
    Sharing,
    LocalLeft,
    RemoteHanging,
}

/// A share grant from the local author to one contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub target: ShareTarget,
    pub contact_id: ContactId,
    pub timestamp: u64,
}

/// A locally managed RSS/Atom feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FeedId(u64);

impl FeedId {
    pub fn new(value: u64) -> Self {
        Self(value)
    }

    pub fn get(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Feed {
    pub id: FeedId,
    pub url: String,
    pub title: String,
    /// Blog that receives posts generated from this feed.
    pub blog_id: GroupId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedEntry {
    pub id: String,
    pub feed_id: FeedId,
    pub title: String,
    pub link: Option<String>,
    pub summary: String,
    pub published: Option<String>,
}

/// A reference to an attachment message in a contact group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentHeader {
    pub message_id: MessageId,
    pub content_type: String,
}

/// Metadata for a locally stored or received attachment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub header: AttachmentHeader,
    pub contact_id: ContactId,
    pub timestamp: u64,
    pub size: u64,
}

/// A text message in a private conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationMessage {
    pub id: MessageId,
    pub contact_id: ContactId,
    pub group_id: GroupId,
    pub timestamp: u64,
    pub local: bool,
    pub read: bool,
    pub text: String,
    pub attachments: Vec<AttachmentHeader>,
}

/// Events emitted by the client core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BriarEvent {
    IdentityReady(LocalIdentity),
    ContactAdded(Contact),
    ContactRemoved(ContactId),
    ContactUpdated(Contact),
    ConversationMessageAdded(ConversationMessage),
    ConversationMessageRead {
        contact_id: ContactId,
        message_id: MessageId,
        read: bool,
    },
    ConversationMessageRemoved {
        contact_id: ContactId,
        message_id: MessageId,
    },
    BlogPostAdded(BlogPost),
    BlogCommentAdded(BlogComment),
    ForumCreated(Forum),
    ForumPostAdded(ForumPost),
    AvatarUpdated(Avatar),
    FeedUpdated(Feed),
    PrivateGroupCreated(PrivateGroup),
    PrivateGroupUpdated(PrivateGroup),
    PrivateGroupMessageAdded(PrivateGroupMessage),
    IntroductionCreated(Introduction),
    IntroductionUpdated(Introduction),
    ShareAdded(Share),
    ShareRemoved(Share),
    SharingInvitationReceived(SharingInvitation),
    SharingInvitationUpdated(SharingInvitation),
    CoreStarted,
    CoreStopped,
}
