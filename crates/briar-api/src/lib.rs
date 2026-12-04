//! Platform-independent application contract for Briar UIs.
//!
//! This crate is intentionally implementation-free. Android, desktop, iOS,
//! headless, and test harnesses can depend on it without pulling in the core
//! implementation.
#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod types;

pub use client::{BriarClient, EventListener};
pub use error::BriarError;
pub use types::{
    Attachment, AttachmentHeader, Avatar, Blog, BlogComment, BlogPost, BriarEvent, Capabilities,
    Contact, ContactId, Conversation, ConversationMessage, Feed, FeedEntry, FeedId, Forum,
    ForumPost, Introduction, IntroductionStatus, LocalIdentity, PrivateGroup, PrivateGroupMessage,
    Share, ShareTarget, SharedGroupDescriptor, SharingInvitation, SharingInvitationStatus,
    SharingState, API_VERSION, FORUM_SALT_LENGTH, MAX_ATTACHMENTS_PER_MESSAGE,
    MAX_ATTACHMENT_CONTENT_TYPE_LENGTH, MAX_AVATAR_CONTENT_TYPE_LENGTH, MAX_AVATAR_SIZE,
    MAX_BLOG_COMMENT_TEXT_LENGTH, MAX_BLOG_POST_TEXT_LENGTH, MAX_FEED_ENTRIES,
    MAX_FEED_TITLE_LENGTH, MAX_FEED_URL_LENGTH, MAX_FORUM_NAME_LENGTH, MAX_FORUM_POST_TEXT_LENGTH,
    MAX_INTRODUCTION_MESSAGE_LENGTH, MAX_PRIVATE_GROUP_NAME_LENGTH,
    MAX_PRIVATE_GROUP_POST_TEXT_LENGTH, MAX_PRIVATE_MESSAGE_TEXT_LENGTH, PRIVATE_GROUP_SALT_LENGTH,
};

pub use bramble_api::identity::{Author, AuthorId};
pub use bramble_api::Subscription;
pub use bramble_sync::{GroupId, MessageId};
