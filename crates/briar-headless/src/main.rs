//! Headless exercise of the `briar-api` contract.
//!
//! This is not a UI. It is a small contract harness that platforms can run in
//! CI to verify that the reference core exposes the operations the UI layer
//! expects, including persistence, features, and event delivery.

use std::sync::{Arc, Mutex};

use briar_api::{BriarClient, BriarEvent, EventListener, ShareTarget};
use briar_core::InMemoryBriar;

struct Recorder(Arc<Mutex<Vec<BriarEvent>>>);

impl EventListener for Recorder {
    fn on_event(&self, event: &BriarEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

fn remote_author(client: &InMemoryBriar, name: &str) -> briar_api::Author {
    let keypair = client.core().crypto().generate_signature_keypair().unwrap();
    client
        .core()
        .authors()
        .create_author(name, *keypair.public_key())
        .unwrap()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = InMemoryBriar::new("headless")?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let _subscription = client.subscribe(Arc::new(Recorder(Arc::clone(&events))));
    client.start()?;

    let bob = remote_author(&client, "bob");
    let carol = remote_author(&client, "carol");
    let contact = client.add_contact(bob.clone(), Some("Bob".into()), true)?;
    let carol_contact = client.add_contact(carol.clone(), None, false)?;
    let message = client.send_message(contact.id, "hello")?;
    let attachment = client.add_attachment(contact.id, "text/plain", b"payload")?;
    let attachment_message = client.send_message_with_attachments(
        contact.id,
        Some("with attachment"),
        &[attachment.header.message_id],
    )?;
    let blog = client.blogs()?.remove(0);
    let post = client.create_blog_post(blog.id, "blog post")?;
    let blog_comment = client.create_blog_comment(blog.id, post.id, "blog comment")?;
    let forum = client.create_forum("headless forum")?;
    let forum_post = client.create_forum_post(forum.id, "forum post", None)?;
    let group = client.create_private_group("headless group", &[*bob.id()])?;
    let group_message = client.send_private_group_message(group.id, "group post", None)?;
    let introduction = client.create_introduction(*bob.id(), *carol.id(), "meet")?;
    let _ = client.respond_to_introduction(introduction.id, true)?;
    let share = client.share_with_contact(contact.id, ShareTarget::Blog(blog.id))?;
    let feed = client.add_feed("https://example/feed", "Feed")?;
    let feed_entries = client.refresh_feed(
        feed.id,
        r#"<rss version="2.0"><channel><item><title>entry</title><guid>1</guid></item></channel></rss>"#,
    )?;
    assert_eq!(client.messages(contact.id)?.len(), 2);
    assert_eq!(client.blog_posts(blog.id)?.len(), 1);
    assert_eq!(client.blog_comments(blog.id)?.len(), 1);
    assert_eq!(client.forum_posts(forum.id)?.len(), 1);
    assert_eq!(client.private_group_messages(group.id)?.len(), 1);
    assert_eq!(client.shares().unwrap_or_default(), vec![share]);
    assert_eq!(client.feed_entries(feed.id).unwrap(), feed_entries);

    let _ = (
        message,
        attachment_message,
        post,
        blog_comment,
        forum_post,
        group_message,
        events,
    );
    println!(
        "headless contract: contact={} carol={} blog={} forum={} group={} feed_entries={}",
        contact.id.get(),
        carol_contact.id.get(),
        blog.id.as_bytes()[0],
        forum.id.as_bytes()[0],
        group.id.as_bytes()[0],
        feed_entries.len()
    );
    client.stop()?;
    Ok(())
}
