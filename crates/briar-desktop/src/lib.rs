//! Small desktop adapter over the `briar-api` contract.
//!
//! UI toolkits (egui, GTK, Qt wrappers, Tauri) can own this adapter, poll
//! [`DesktopAdapter::try_event`] from their event loop, and call the delegated
//! commands without linking to the core implementation.

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};

use briar_api::{
    Blog, BlogComment, BlogPost, BriarClient, BriarError, BriarEvent, Capabilities, Contact,
    ContactId, Conversation, ConversationMessage, EventListener, LocalIdentity,
};

struct ChannelListener {
    sender: mpsc::Sender<BriarEvent>,
}

impl EventListener for ChannelListener {
    fn on_event(&self, event: &BriarEvent) {
        let _ = self.sender.send(event.clone());
    }
}

/// Desktop-facing owner of a [`BriarClient`] and its event subscription.
pub struct DesktopAdapter {
    client: Arc<dyn BriarClient>,
    events: Mutex<Receiver<BriarEvent>>,
    subscription: Mutex<Option<briar_api::Subscription>>,
}

impl DesktopAdapter {
    pub fn new(client: Arc<dyn BriarClient>) -> Self {
        let (sender, receiver) = mpsc::channel();
        let subscription = client.subscribe(Arc::new(ChannelListener { sender }));
        Self {
            client,
            events: Mutex::new(receiver),
            subscription: Mutex::new(Some(subscription)),
        }
    }

    pub fn start(&self) -> Result<(), BriarError> {
        self.client.start()
    }

    pub fn stop(&self) -> Result<(), BriarError> {
        self.client.stop()
    }

    pub fn is_running(&self) -> bool {
        self.client.is_running()
    }

    pub fn capabilities(&self) -> Capabilities {
        self.client.capabilities()
    }

    pub fn identity(&self) -> Result<LocalIdentity, BriarError> {
        self.client.identity()
    }

    pub fn contacts(&self) -> Result<Vec<Contact>, BriarError> {
        self.client.contacts()
    }

    pub fn contact(&self, contact_id: ContactId) -> Result<Contact, BriarError> {
        self.client.contact(contact_id)
    }

    pub fn conversations(&self) -> Result<Vec<Conversation>, BriarError> {
        self.client.conversations()
    }

    pub fn messages(&self, contact_id: ContactId) -> Result<Vec<ConversationMessage>, BriarError> {
        self.client.messages(contact_id)
    }

    pub fn send_message(
        &self,
        contact_id: ContactId,
        text: &str,
    ) -> Result<ConversationMessage, BriarError> {
        self.client.send_message(contact_id, text)
    }

    pub fn mark_read(
        &self,
        contact_id: ContactId,
        message_id: briar_api::MessageId,
        read: bool,
    ) -> Result<(), BriarError> {
        self.client.mark_read(contact_id, message_id, read)
    }

    pub fn blogs(&self) -> Result<Vec<Blog>, BriarError> {
        self.client.blogs()
    }

    pub fn create_blog_post(
        &self,
        blog_id: briar_api::GroupId,
        text: &str,
    ) -> Result<BlogPost, BriarError> {
        self.client.create_blog_post(blog_id, text)
    }

    pub fn create_blog_comment(
        &self,
        blog_id: briar_api::GroupId,
        parent_id: briar_api::MessageId,
        text: &str,
    ) -> Result<BlogComment, BriarError> {
        self.client.create_blog_comment(blog_id, parent_id, text)
    }

    pub fn blog_comments(
        &self,
        blog_id: briar_api::GroupId,
    ) -> Result<Vec<BlogComment>, BriarError> {
        self.client.blog_comments(blog_id)
    }

    /// Non-blocking event poll for the UI event loop.
    pub fn try_event(&self) -> Option<BriarEvent> {
        let events = self.events.lock().expect("desktop event lock poisoned");
        events.try_recv().ok()
    }
}

impl Drop for DesktopAdapter {
    fn drop(&mut self) {
        if let Some(subscription) = self
            .subscription
            .lock()
            .expect("desktop subscription lock poisoned")
            .take()
        {
            subscription.unsubscribe();
        }
    }
}
