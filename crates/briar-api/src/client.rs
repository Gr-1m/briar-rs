use std::sync::Arc;

use bramble_api::identity::AuthorId;
use bramble_api::Subscription;
use bramble_sync::{GroupId, MessageId};

use crate::error::BriarError;
use crate::types::{
    Attachment, Avatar, Blog, BlogComment, BlogPost, BriarEvent, Capabilities, Contact, ContactId,
    Conversation, ConversationMessage, Feed, FeedEntry, FeedId, Forum, ForumPost, Introduction,
    LocalIdentity, PrivateGroup, PrivateGroupMessage, Share, ShareTarget, SharingInvitation,
    SharingState,
};

/// Receives application events from a [`BriarClient`].
pub trait EventListener: Send + Sync {
    fn on_event(&self, event: &BriarEvent);
}

/// The platform-independent application contract.
///
/// UIs should depend only on this trait and the DTOs in this crate. The
/// concrete `briar-core` implementation can be swapped for a different
/// backend (desktop, Android, iOS, headless) without changing the contract.
pub trait BriarClient: Send + Sync {
    fn start(&self) -> Result<(), BriarError>;
    fn stop(&self) -> Result<(), BriarError>;
    fn is_running(&self) -> bool;
    fn capabilities(&self) -> Capabilities;

    fn identity(&self) -> Result<LocalIdentity, BriarError>;
    fn contacts(&self) -> Result<Vec<Contact>, BriarError>;
    fn contact(&self, contact_id: ContactId) -> Result<Contact, BriarError>;
    fn add_contact(
        &self,
        author: bramble_api::identity::Author,
        alias: Option<String>,
        verified: bool,
    ) -> Result<Contact, BriarError>;
    fn remove_contact(&self, contact_id: ContactId) -> Result<(), BriarError>;
    fn set_contact_alias(
        &self,
        contact_id: ContactId,
        alias: Option<String>,
    ) -> Result<Contact, BriarError>;
    fn set_contact_verified(
        &self,
        contact_id: ContactId,
        verified: bool,
    ) -> Result<Contact, BriarError>;
    /// Sets or clears the per-contact message retention policy.
    fn set_auto_delete(
        &self,
        contact_id: ContactId,
        auto_delete_ms: Option<u64>,
    ) -> Result<Contact, BriarError>;

    fn conversations(&self) -> Result<Vec<Conversation>, BriarError>;
    fn messages(&self, contact_id: ContactId) -> Result<Vec<ConversationMessage>, BriarError>;
    fn send_message(
        &self,
        contact_id: ContactId,
        text: &str,
    ) -> Result<ConversationMessage, BriarError>;
    /// Stores an attachment in a contact's group and returns its header.
    fn add_attachment(
        &self,
        contact_id: ContactId,
        content_type: &str,
        data: &[u8],
    ) -> Result<Attachment, BriarError>;
    /// Reads the payload of a previously stored or received attachment.
    fn attachment(
        &self,
        contact_id: ContactId,
        attachment_id: MessageId,
    ) -> Result<Vec<u8>, BriarError>;
    fn delete_attachment(
        &self,
        contact_id: ContactId,
        attachment_id: MessageId,
    ) -> Result<(), BriarError>;
    /// Sends a private message with zero or more attachment headers.
    fn send_message_with_attachments(
        &self,
        contact_id: ContactId,
        text: Option<&str>,
        attachment_ids: &[MessageId],
    ) -> Result<ConversationMessage, BriarError>;

    fn blogs(&self) -> Result<Vec<Blog>, BriarError>;
    fn blog(&self, blog_id: GroupId) -> Result<Blog, BriarError>;
    fn create_blog_post(&self, blog_id: GroupId, text: &str) -> Result<BlogPost, BriarError>;
    fn blog_posts(&self, blog_id: GroupId) -> Result<Vec<BlogPost>, BriarError>;
    fn mark_blog_post_read(
        &self,
        blog_id: GroupId,
        post_id: MessageId,
        read: bool,
    ) -> Result<(), BriarError>;
    fn create_blog_comment(
        &self,
        blog_id: GroupId,
        parent_id: MessageId,
        text: &str,
    ) -> Result<BlogComment, BriarError>;
    fn blog_comments(&self, blog_id: GroupId) -> Result<Vec<BlogComment>, BriarError>;
    fn mark_blog_comment_read(
        &self,
        blog_id: GroupId,
        comment_id: MessageId,
        read: bool,
    ) -> Result<(), BriarError>;

    fn create_forum(&self, name: &str) -> Result<Forum, BriarError>;
    fn forums(&self) -> Result<Vec<Forum>, BriarError>;
    fn forum(&self, forum_id: GroupId) -> Result<Forum, BriarError>;
    fn remove_forum(&self, forum_id: GroupId) -> Result<(), BriarError>;
    fn create_forum_post(
        &self,
        forum_id: GroupId,
        text: &str,
        parent: Option<MessageId>,
    ) -> Result<ForumPost, BriarError>;
    fn forum_posts(&self, forum_id: GroupId) -> Result<Vec<ForumPost>, BriarError>;
    fn mark_forum_post_read(
        &self,
        forum_id: GroupId,
        post_id: MessageId,
        read: bool,
    ) -> Result<(), BriarError>;

    fn set_avatar(&self, content_type: &str, data: &[u8]) -> Result<Avatar, BriarError>;
    fn avatar(&self, author_id: AuthorId) -> Result<Option<Avatar>, BriarError>;
    fn delete_avatar(&self) -> Result<(), BriarError>;

    fn add_feed(&self, url: &str, title: &str) -> Result<Feed, BriarError>;
    fn feeds(&self) -> Result<Vec<Feed>, BriarError>;
    fn remove_feed(&self, feed_id: FeedId) -> Result<(), BriarError>;
    /// Parses an RSS 2.0 or Atom document supplied by the platform and
    /// replaces the feed's entries.
    fn refresh_feed(&self, feed_id: FeedId, document: &str) -> Result<Vec<FeedEntry>, BriarError>;
    fn feed_entries(&self, feed_id: FeedId) -> Result<Vec<FeedEntry>, BriarError>;

    fn create_private_group(
        &self,
        name: &str,
        member_ids: &[AuthorId],
    ) -> Result<PrivateGroup, BriarError>;
    fn private_groups(&self) -> Result<Vec<PrivateGroup>, BriarError>;
    fn private_group(&self, group_id: GroupId) -> Result<PrivateGroup, BriarError>;
    fn remove_private_group(&self, group_id: GroupId) -> Result<(), BriarError>;
    fn add_private_group_member(
        &self,
        group_id: GroupId,
        member_id: AuthorId,
    ) -> Result<PrivateGroup, BriarError>;
    fn remove_private_group_member(
        &self,
        group_id: GroupId,
        member_id: AuthorId,
    ) -> Result<PrivateGroup, BriarError>;
    fn send_private_group_message(
        &self,
        group_id: GroupId,
        text: &str,
        parent: Option<MessageId>,
    ) -> Result<PrivateGroupMessage, BriarError>;
    fn private_group_messages(
        &self,
        group_id: GroupId,
    ) -> Result<Vec<PrivateGroupMessage>, BriarError>;

    fn create_introduction(
        &self,
        first: AuthorId,
        second: AuthorId,
        message: &str,
    ) -> Result<Introduction, BriarError>;
    fn introductions(&self) -> Result<Vec<Introduction>, BriarError>;
    fn introduction(&self, introduction_id: u64) -> Result<Introduction, BriarError>;
    fn respond_to_introduction(
        &self,
        introduction_id: u64,
        accept: bool,
    ) -> Result<Introduction, BriarError>;
    fn remove_introduction(&self, introduction_id: u64) -> Result<(), BriarError>;

    fn share_with_contact(
        &self,
        contact_id: ContactId,
        target: ShareTarget,
    ) -> Result<Share, BriarError>;
    fn shares(&self) -> Result<Vec<Share>, BriarError>;
    fn shares_for_contact(&self, contact_id: ContactId) -> Result<Vec<Share>, BriarError>;
    fn remove_share(&self, contact_id: ContactId, target: ShareTarget) -> Result<(), BriarError>;
    fn sharing_invitations(&self) -> Result<Vec<SharingInvitation>, BriarError>;
    fn respond_to_sharing_invitation(
        &self,
        invitation_id: MessageId,
        accept: bool,
    ) -> Result<SharingInvitation, BriarError>;
    fn sharing_state(
        &self,
        contact_id: ContactId,
        target: ShareTarget,
    ) -> Result<SharingState, BriarError>;
    fn mark_read(
        &self,
        contact_id: ContactId,
        message_id: MessageId,
        read: bool,
    ) -> Result<(), BriarError>;

    fn subscribe(&self, listener: Arc<dyn EventListener>) -> Subscription;
}
