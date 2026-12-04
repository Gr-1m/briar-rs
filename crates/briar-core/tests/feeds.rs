use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, BriarError, FeedId};
use briar_core::InMemoryBriar;

const RSS: &str = r#"<?xml version="1.0"?>
<rss version="2.0"><channel><title>News</title>
  <item><title>First</title><link>https://example/1</link>
    <description>Summary one</description><guid>one</guid>
    <pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate></item>
  <item><title>Second</title><link>https://example/2</link></item>
</channel></rss>"#;

#[test]
fn feed_add_refresh_and_remove() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    assert!(alice.capabilities().feeds);
    let feed = alice.add_feed("https://example/feed", "News").unwrap();
    assert_eq!(feed.id, FeedId::new(1));
    assert_eq!(alice.feeds().unwrap(), vec![feed.clone()]);
    assert!(alice.feed_entries(feed.id).unwrap().is_empty());
    let blog = alice.blog(feed.blog_id).unwrap();
    assert!(blog.rss_feed);
    assert!(alice.blog_posts(feed.blog_id).unwrap().is_empty());

    let entries = alice.refresh_feed(feed.id, RSS).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, "one");
    assert_eq!(entries[0].title, "First");
    assert_eq!(entries[0].link.as_deref(), Some("https://example/1"));
    assert_eq!(
        entries[0].published.as_deref(),
        Some("Mon, 01 Jan 2024 00:00:00 GMT")
    );
    assert_eq!(alice.feed_entries(feed.id).unwrap(), entries);
    let posts = alice.blog_posts(feed.blog_id).unwrap();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].text, "<h1>First</h1><p>Summary one</p><p><a href=\"https://example/1\">https://example/1</a></p>");
    assert_eq!(
        posts[1].text,
        "<h1>Second</h1><p><a href=\"https://example/2\">https://example/2</a></p>"
    );
    // Refreshing the same document must not duplicate posts.
    alice.refresh_feed(feed.id, RSS).unwrap();
    assert_eq!(alice.blog_posts(feed.blog_id).unwrap().len(), 2);

    alice.remove_feed(feed.id).unwrap();
    assert!(matches!(
        alice.blog(feed.blog_id),
        Err(BriarError::NotFound)
    ));
    assert!(alice.feeds().unwrap().is_empty());
    assert!(matches!(
        alice.feed_entries(feed.id),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn feed_validation_and_bad_xml() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    assert!(matches!(
        alice.add_feed("", "x"),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.add_feed("https://example", &"t".repeat(257)),
        Err(BriarError::InvalidArgument(_))
    ));
    let feed = alice.add_feed("https://example/feed", "Feed").unwrap();
    assert!(matches!(
        alice.refresh_feed(feed.id, "<not-xml"),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.refresh_feed(FeedId::new(99), RSS),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn feeds_survive_encrypted_reopen() {
    let path = std::env::temp_dir().join(format!(
        "briar-feed-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let feed = alice.add_feed("https://example/feed", "News").unwrap();
    let entries = alice.refresh_feed(feed.id, RSS).unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.feeds().unwrap(), vec![feed.clone()]);
    assert_eq!(reopened.feed_entries(feed.id).unwrap(), entries);
    assert_eq!(reopened.blog_posts(feed.blog_id).unwrap().len(), 2);
    let next = reopened.add_feed("https://example/other", "Other").unwrap();
    assert_eq!(next.id, FeedId::new(2));
    std::fs::remove_file(path).unwrap();
}
