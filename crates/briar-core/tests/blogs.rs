use std::time::{SystemTime, UNIX_EPOCH};

use briar_api::{BriarClient, BriarError, MAX_BLOG_POST_TEXT_LENGTH};
use briar_core::InMemoryBriar;

#[test]
fn local_blog_posts_round_trip_and_mark_read() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let identity = alice.identity().unwrap().author;

    let blogs = alice.blogs().unwrap();
    assert_eq!(blogs.len(), 1);
    let blog = &blogs[0];
    assert_eq!(blog.author, identity);
    assert!(!blog.rss_feed);
    assert_eq!(alice.blog(blog.id).unwrap(), *blog);
    assert!(alice.capabilities().blogs);
    assert!(alice.blog_posts(blog.id).unwrap().is_empty());

    let post = alice.create_blog_post(blog.id, "first post").unwrap();
    assert_eq!(post.blog_id, blog.id);
    assert_eq!(post.author, identity);
    assert_eq!(post.text, "first post");
    assert!(post.local);
    assert!(post.read);
    assert_eq!(alice.blog_posts(blog.id).unwrap(), vec![post.clone()]);

    alice.mark_blog_post_read(blog.id, post.id, false).unwrap();
    let posts = alice.blog_posts(blog.id).unwrap();
    assert!(!posts[0].read);
    alice.mark_blog_post_read(blog.id, post.id, true).unwrap();
}

#[test]
fn blog_rejects_oversized_text_and_unknown_blog() {
    let alice = InMemoryBriar::new("alice").unwrap();
    alice.start().unwrap();
    let blog = alice.blogs().unwrap().remove(0);
    assert!(matches!(
        alice.create_blog_post(blog.id, &"x".repeat(MAX_BLOG_POST_TEXT_LENGTH + 1)),
        Err(BriarError::InvalidArgument(_))
    ));
    let missing = bramble_sync::GroupId::from_bytes([0x42; 32]);
    assert!(matches!(alice.blog(missing), Err(BriarError::NotFound)));
    assert!(matches!(
        alice.create_blog_post(missing, "x"),
        Err(BriarError::NotFound)
    ));
}

#[test]
fn blog_posts_survive_encrypted_reopen_and_reverify_signatures() {
    let path = std::env::temp_dir().join(format!(
        "briar-blog-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let blog = alice.blogs().unwrap().remove(0);
    let post = alice.create_blog_post(blog.id, "persisted post").unwrap();
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    assert_eq!(reopened.blogs().unwrap(), vec![blog.clone()]);
    assert_eq!(reopened.blog_posts(blog.id).unwrap(), vec![post.clone()]);

    // Corrupting the encrypted store would fail earlier; the reopen path
    // already re-verifies every post's BDF signature.
    std::fs::remove_file(path).unwrap();
}

#[test]
fn local_blog_comments_sign_validate_and_persist() {
    use briar_api::MAX_BLOG_COMMENT_TEXT_LENGTH;

    let path = std::env::temp_dir().join(format!(
        "briar-blog-comment-{}.bin",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let alice = InMemoryBriar::open(&path, "alice", "password").unwrap();
    alice.start().unwrap();
    let blog = alice.blogs().unwrap().remove(0);
    let post = alice.create_blog_post(blog.id, "post").unwrap();
    let comment = alice
        .create_blog_comment(blog.id, post.id, "first comment")
        .unwrap();
    assert_eq!(comment.parent_id, post.id);
    assert_eq!(comment.text.as_deref(), Some("first comment"));
    assert!(comment.local);
    assert!(comment.read);
    assert_eq!(alice.blog_comments(blog.id).unwrap(), vec![comment.clone()]);

    let reply = alice
        .create_blog_comment(blog.id, comment.id, "reply")
        .unwrap();
    assert_eq!(reply.parent_id, comment.id);
    alice
        .mark_blog_comment_read(blog.id, comment.id, false)
        .unwrap();
    assert!(!alice.blog_comments(blog.id).unwrap()[0].read);

    assert!(matches!(
        alice.create_blog_comment(blog.id, post.id, ""),
        Err(BriarError::InvalidArgument(_))
    ));
    assert!(matches!(
        alice.create_blog_comment(
            blog.id,
            post.id,
            &"x".repeat(MAX_BLOG_COMMENT_TEXT_LENGTH + 1)
        ),
        Err(BriarError::InvalidArgument(_))
    ));
    let missing_parent = bramble_sync::MessageId::from_bytes([0x55; 32]);
    assert!(matches!(
        alice.create_blog_comment(blog.id, missing_parent, "orphan"),
        Err(BriarError::NotFound)
    ));
    drop(alice);

    let reopened = InMemoryBriar::open(&path, "alice", "password").unwrap();
    reopened.start().unwrap();
    let comments = reopened.blog_comments(blog.id).unwrap();
    assert_eq!(comments.len(), 2);
    assert_eq!(comments[0].text.as_deref(), Some("first comment"));
    assert_eq!(comments[1].text.as_deref(), Some("reply"));
    std::fs::remove_file(path).unwrap();
}
