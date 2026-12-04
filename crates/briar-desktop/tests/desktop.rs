use std::sync::Arc;

use briar_api::{BriarClient, BriarEvent};
use briar_core::InMemoryBriar;
use briar_desktop::DesktopAdapter;

fn remote_author(client: &InMemoryBriar, name: &str) -> briar_api::Author {
    let keypair = client.core().crypto().generate_signature_keypair().unwrap();
    client
        .core()
        .authors()
        .create_author(name, *keypair.public_key())
        .unwrap()
}

#[test]
fn desktop_adapter_drives_contract_and_events() {
    let core = Arc::new(InMemoryBriar::new("desktop").unwrap());
    let adapter = DesktopAdapter::new(core.clone());
    adapter.start().unwrap();
    assert!(adapter.is_running());
    assert_eq!(adapter.identity().unwrap().author.name(), "desktop");

    let bob = remote_author(&core, "bob");
    let contact = core.add_contact(bob, None, true).unwrap();
    let message = adapter.send_message(contact.id, "hello desktop").unwrap();
    assert_eq!(adapter.messages(contact.id).unwrap(), vec![message.clone()]);
    assert!(!adapter.contacts().unwrap().is_empty());
    let blog = adapter.blogs().unwrap().remove(0);
    let post = adapter.create_blog_post(blog.id, "desktop post").unwrap();
    let comment = adapter
        .create_blog_comment(blog.id, post.id, "desktop comment")
        .unwrap();
    assert_eq!(
        adapter.blog_comments(blog.id).unwrap(),
        vec![comment.clone()]
    );

    let mut saw_message = false;
    let mut saw_comment = false;
    while let Some(event) = adapter.try_event() {
        if matches!(&event, BriarEvent::ConversationMessageAdded(m) if m.id == message.id) {
            saw_message = true;
        }
        if matches!(&event, BriarEvent::BlogCommentAdded(c) if c.id == comment.id) {
            saw_comment = true;
        }
    }
    assert!(saw_message);
    assert!(saw_comment);
    adapter.stop().unwrap();
}
