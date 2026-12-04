//! SQLCipher store with normalized entity tables.
//!
//! Each top-level entity is stored in its own table with key columns; BDF is
//! used only for the small nested values that do not need independent queries
//! (author records, signatures, raw sync messages).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bramble_bdf::Value;
use rusqlite::{params, Connection};

use crate::storage::{
    BriarStore, PersistedAttachment, PersistedAuthor, PersistedAvatar, PersistedBlog,
    PersistedBlogComment, PersistedBlogPost, PersistedContact, PersistedFeed, PersistedFeedEntry,
    PersistedForum, PersistedForumPost, PersistedIdentity, PersistedIntroduction,
    PersistedIntroductionSession, PersistedMessage, PersistedPrivateGroup,
    PersistedPrivateGroupMessage, PersistedShare, PersistedSharingInvitation,
    PersistedSharingState, PersistedState, StorageError,
};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    author BLOB NOT NULL,
    signature_seed BLOB NOT NULL,
    handshake_secret BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS contacts (
    contact_id INTEGER PRIMARY KEY, author BLOB NOT NULL, local_author_id BLOB NOT NULL,
    alias TEXT, verified INTEGER NOT NULL, added_at INTEGER NOT NULL,
    auto_delete_ms INTEGER, group_id BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    contact_id INTEGER NOT NULL, id BLOB NOT NULL, group_id BLOB NOT NULL,
    timestamp INTEGER NOT NULL, local INTEGER NOT NULL, read INTEGER NOT NULL,
    text TEXT NOT NULL, raw BLOB NOT NULL, PRIMARY KEY (contact_id, id)
);
CREATE TABLE IF NOT EXISTS attachments (
    contact_id INTEGER NOT NULL, id BLOB NOT NULL, group_id BLOB NOT NULL,
    timestamp INTEGER NOT NULL, content_type TEXT NOT NULL, descriptor_length INTEGER NOT NULL,
    raw BLOB NOT NULL, PRIMARY KEY (contact_id, id)
);
CREATE TABLE IF NOT EXISTS sharing_messages (
    contact_id INTEGER NOT NULL, id BLOB NOT NULL, raw BLOB NOT NULL,
    PRIMARY KEY (contact_id, id)
);
CREATE TABLE IF NOT EXISTS blogs (
    id BLOB PRIMARY KEY, author BLOB NOT NULL, rss_feed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS blog_posts (
    blog_id BLOB NOT NULL, id BLOB NOT NULL, timestamp INTEGER NOT NULL, text TEXT NOT NULL,
    local INTEGER NOT NULL, read INTEGER NOT NULL, raw BLOB NOT NULL,
    PRIMARY KEY (blog_id, id)
);
CREATE TABLE IF NOT EXISTS blog_comments (
    blog_id BLOB NOT NULL, id BLOB NOT NULL, parent_id BLOB NOT NULL,
    timestamp INTEGER NOT NULL, text TEXT, local INTEGER NOT NULL, read INTEGER NOT NULL,
    raw BLOB NOT NULL, PRIMARY KEY (blog_id, id)
);
CREATE TABLE IF NOT EXISTS forums (
    id BLOB PRIMARY KEY, name TEXT NOT NULL, salt BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS forum_posts (
    forum_id BLOB NOT NULL, id BLOB NOT NULL, timestamp INTEGER NOT NULL, text TEXT NOT NULL,
    parent BLOB, local INTEGER NOT NULL, read INTEGER NOT NULL, raw BLOB NOT NULL,
    PRIMARY KEY (forum_id, id)
);
CREATE TABLE IF NOT EXISTS private_groups (
    id BLOB PRIMARY KEY, name TEXT NOT NULL, salt BLOB NOT NULL, creator BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS private_group_members (
    group_id BLOB NOT NULL, author_id BLOB NOT NULL, PRIMARY KEY (group_id, author_id)
);
CREATE TABLE IF NOT EXISTS private_group_messages (
    group_id BLOB NOT NULL, id BLOB NOT NULL, timestamp INTEGER NOT NULL, text TEXT NOT NULL,
    parent BLOB, local INTEGER NOT NULL, raw BLOB NOT NULL, PRIMARY KEY (group_id, id)
);
CREATE TABLE IF NOT EXISTS private_group_joins (
    group_id BLOB NOT NULL, id BLOB NOT NULL, raw BLOB NOT NULL, PRIMARY KEY (group_id, id)
);
CREATE TABLE IF NOT EXISTS avatars (
    author_id BLOB PRIMARY KEY, content_type TEXT NOT NULL, data BLOB NOT NULL,
    version INTEGER NOT NULL, raw BLOB
);
CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY, url TEXT NOT NULL, title TEXT NOT NULL,
    blog_id BLOB NOT NULL, author BLOB NOT NULL, seed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_entries (
    feed_id INTEGER NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, link TEXT, summary TEXT,
    published TEXT, PRIMARY KEY (feed_id, id)
);
CREATE TABLE IF NOT EXISTS introductions (
    id INTEGER PRIMARY KEY, introducer BLOB NOT NULL, first BLOB NOT NULL, second BLOB NOT NULL,
    message TEXT NOT NULL, status INTEGER NOT NULL, timestamp INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS introduction_sessions (
    session_id BLOB NOT NULL, contact_id INTEGER NOT NULL, data BLOB NOT NULL,
    PRIMARY KEY (session_id, contact_id)
);
CREATE TABLE IF NOT EXISTS shares (
    target_kind INTEGER NOT NULL, group_id BLOB NOT NULL, contact_id INTEGER NOT NULL,
    timestamp INTEGER NOT NULL, PRIMARY KEY (target_kind, group_id, contact_id)
);
CREATE TABLE IF NOT EXISTS sharing_invitations (
    id BLOB PRIMARY KEY, contact_id INTEGER NOT NULL, target_kind INTEGER NOT NULL,
    group_id BLOB NOT NULL, name TEXT NOT NULL, salt BLOB NOT NULL, creator BLOB NOT NULL,
    inviter BLOB NOT NULL, timestamp INTEGER NOT NULL, status INTEGER NOT NULL,
    creator_signature BLOB, invite_timestamp INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sharing_states (
    target_kind INTEGER NOT NULL, group_id BLOB NOT NULL, contact_id INTEGER NOT NULL,
    state INTEGER NOT NULL, PRIMARY KEY (target_kind, group_id, contact_id)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
"#;

pub(crate) struct RelationalSqlCipherStore {
    path: PathBuf,
    password: String,
}

impl RelationalSqlCipherStore {
    pub fn new(path: impl Into<PathBuf>, password: &str) -> Self {
        Self {
            path: path.into(),
            password: password.to_owned(),
        }
    }

    fn open(&self) -> Result<Connection, StorageError> {
        let connection = Connection::open(&self.path)?;
        connection.pragma_update(None, "key", &self.password)?;
        connection.pragma_update(None, "cipher_memory_security", "ON")?;
        connection.execute_batch(SCHEMA)?;
        Ok(connection)
    }
}

fn author_value(author: &PersistedAuthor) -> Result<Vec<u8>, StorageError> {
    Ok(bramble_bdf::to_vec(&Value::List(vec![
        Value::Raw(author.id.to_vec()),
        Value::Int(i64::from(author.format_version)),
        Value::String(author.name.clone()),
        Value::Raw(author.public_key.to_vec()),
    ])))
}

fn author_from_blob(blob: &[u8]) -> Result<PersistedAuthor, StorageError> {
    let Value::List(items) = bramble_bdf::decode_exact(blob)? else {
        return Err(StorageError::Format("author is not a list".into()));
    };
    if items.len() != 4 {
        return Err(StorageError::Format("invalid author".into()));
    }
    let Value::Raw(id) = &items[0] else {
        return Err(StorageError::Format("author id".into()));
    };
    let Value::Int(version) = items[1] else {
        return Err(StorageError::Format("author version".into()));
    };
    let Value::String(name) = &items[2] else {
        return Err(StorageError::Format("author name".into()));
    };
    let Value::Raw(public_key) = &items[3] else {
        return Err(StorageError::Format("author key".into()));
    };
    Ok(PersistedAuthor {
        id: id32(id)?,
        format_version: u32::try_from(version)
            .map_err(|_| StorageError::Format("author version".into()))?,
        name: name.clone(),
        public_key: public_key
            .as_slice()
            .try_into()
            .map_err(|_| StorageError::Format("author key".into()))?,
    })
}

fn id32(blob: &[u8]) -> Result<[u8; 32], StorageError> {
    blob.try_into()
        .map_err(|_| StorageError::Format("expected 32-byte id".into()))
}

impl BriarStore for RelationalSqlCipherStore {
    fn load(&self) -> Result<Option<PersistedState>, StorageError> {
        let connection = self.open()?;
        let identity = match connection.query_row(
            "SELECT author, signature_seed, handshake_secret, created_at FROM identity WHERE id=1",
            [],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, u64>(3)?,
                ))
            },
        ) {
            Ok((author, signature_seed, handshake_secret, created_at)) => PersistedIdentity {
                author: author_from_blob(&author)?,
                signature_seed: id32(&signature_seed)?,
                handshake_secret: id32(&handshake_secret)?,
                created_at,
            },
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut contacts = Vec::new();
        {
            let mut stmt = connection.prepare("SELECT contact_id, author, local_author_id, alias, verified, added_at, auto_delete_ms, group_id FROM contacts")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, u64>(5)?,
                    row.get::<_, Option<u64>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                ))
            })?;
            for row in rows {
                let (
                    contact_id,
                    author_blob,
                    local_author_id,
                    alias,
                    verified,
                    added_at,
                    auto_delete_ms,
                    group_id,
                ) = row?;
                let author = author_from_blob(&author_blob)?;
                let mut messages = Vec::new();
                let mut msg_stmt = connection.prepare("SELECT id, group_id, timestamp, local, read, text, raw FROM messages WHERE contact_id=?1 ORDER BY timestamp")?;
                for msg in msg_stmt.query_map([contact_id], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, u64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Vec<u8>>(6)?,
                    ))
                })? {
                    let (id, group, timestamp, local, read, text, raw) = msg?;
                    messages.push(PersistedMessage {
                        id: id32(&id)?,
                        group_id: id32(&group)?,
                        contact_id,
                        timestamp,
                        local: local != 0,
                        read: read != 0,
                        text,
                        raw,
                    });
                }
                let mut attachments = Vec::new();
                let mut att_stmt = connection.prepare("SELECT id, group_id, timestamp, content_type, descriptor_length, raw FROM attachments WHERE contact_id=?1")?;
                for att in att_stmt.query_map([contact_id], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, u64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, u32>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                })? {
                    let (id, group, timestamp, content_type, descriptor_length, raw) = att?;
                    attachments.push(PersistedAttachment {
                        id: id32(&id)?,
                        group_id: id32(&group)?,
                        contact_id,
                        timestamp,
                        content_type,
                        descriptor_length,
                        raw,
                    });
                }
                let mut sharing_raw = Vec::new();
                let mut share_stmt =
                    connection.prepare("SELECT raw FROM sharing_messages WHERE contact_id=?1")?;
                for raw in share_stmt.query_map([contact_id], |row| row.get::<_, Vec<u8>>(0))? {
                    sharing_raw.push(raw?);
                }
                contacts.push(PersistedContact {
                    contact_id,
                    author,
                    local_author_id: id32(&local_author_id)?,
                    alias,
                    verified: verified != 0,
                    added_at,
                    auto_delete_ms,
                    group_id: id32(&group_id)?,
                    messages,
                    attachments,
                    sharing_raw,
                });
            }
        }
        let mut blogs = Vec::new();
        {
            let mut stmt = connection.prepare("SELECT id, author, rss_feed FROM blogs")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })? {
                let (id, author_blob, rss_feed) = row?;
                let id = id32(&id)?;
                let author = author_from_blob(&author_blob)?;
                let mut posts = Vec::new();
                let mut post_stmt = connection.prepare(
                    "SELECT id, timestamp, text, local, read, raw FROM blog_posts WHERE blog_id=?1",
                )?;
                for post in post_stmt.query_map([&id], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                })? {
                    let (post_id, timestamp, text, local, read, raw) = post?;
                    posts.push(PersistedBlogPost {
                        id: id32(&post_id)?,
                        blog_id: id,
                        timestamp,
                        text,
                        local: local != 0,
                        read: read != 0,
                        raw,
                    });
                }
                let mut comments = Vec::new();
                let mut comment_stmt = connection.prepare("SELECT id, parent_id, timestamp, text, local, read, raw FROM blog_comments WHERE blog_id=?1")?;
                for comment in comment_stmt.query_map([&id], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, u64>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Vec<u8>>(6)?,
                    ))
                })? {
                    let (comment_id, parent_id, timestamp, text, local, read, raw) = comment?;
                    comments.push(PersistedBlogComment {
                        id: id32(&comment_id)?,
                        blog_id: id,
                        parent_id: id32(&parent_id)?,
                        timestamp,
                        text,
                        local: local != 0,
                        read: read != 0,
                        raw,
                    });
                }
                blogs.push(PersistedBlog {
                    id,
                    author,
                    rss_feed: rss_feed != 0,
                    posts,
                    comments,
                });
            }
        }
        let mut forums = Vec::new();
        {
            let mut stmt = connection.prepare("SELECT id, name, salt FROM forums")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })? {
                let (id, name, salt) = row?;
                let id = id32(&id)?;
                let mut posts = Vec::new();
                let mut post_stmt = connection.prepare("SELECT id, timestamp, text, parent, local, read, raw FROM forum_posts WHERE forum_id=?1")?;
                for post in post_stmt.query_map([&id], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Vec<u8>>(6)?,
                    ))
                })? {
                    let (post_id, timestamp, text, parent, local, read, raw) = post?;
                    posts.push(PersistedForumPost {
                        id: id32(&post_id)?,
                        forum_id: id,
                        timestamp,
                        text,
                        parent: parent.as_deref().map(id32).transpose()?,
                        local: local != 0,
                        read: read != 0,
                        raw,
                    });
                }
                forums.push(PersistedForum {
                    id,
                    name,
                    salt,
                    posts,
                });
            }
        }
        let mut private_groups = Vec::new();
        {
            let mut stmt =
                connection.prepare("SELECT id, name, salt, creator FROM private_groups")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })? {
                let (id, name, salt, creator_blob) = row?;
                let id = id32(&id)?;
                let creator = author_from_blob(&creator_blob)?;
                let mut members = Vec::new();
                let mut member_stmt = connection
                    .prepare("SELECT author_id FROM private_group_members WHERE group_id=?1")?;
                for member in member_stmt.query_map([&id], |row| row.get::<_, Vec<u8>>(0))? {
                    members.push(id32(&member?)?);
                }
                let mut messages = Vec::new();
                let mut msg_stmt = connection.prepare("SELECT id, timestamp, text, parent, local, raw FROM private_group_messages WHERE group_id=?1")?;
                for msg in msg_stmt.query_map([&id], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                })? {
                    let (msg_id, timestamp, text, parent, local, raw) = msg?;
                    messages.push(PersistedPrivateGroupMessage {
                        id: id32(&msg_id)?,
                        group_id: id,
                        timestamp,
                        text,
                        parent: parent.as_deref().map(id32).transpose()?,
                        local: local != 0,
                        raw,
                    });
                }
                let mut joins = Vec::new();
                let mut join_stmt =
                    connection.prepare("SELECT raw FROM private_group_joins WHERE group_id=?1")?;
                for join in join_stmt.query_map([&id], |row| row.get::<_, Vec<u8>>(0))? {
                    joins.push(join?);
                }
                private_groups.push(PersistedPrivateGroup {
                    id,
                    name,
                    salt,
                    creator,
                    members,
                    messages,
                    joins,
                });
            }
        }
        let mut avatars = Vec::new();
        {
            let mut stmt = connection
                .prepare("SELECT author_id, content_type, data, version, raw FROM avatars")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, u64>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                ))
            })? {
                let (id, content_type, data, version, raw) = row?;
                avatars.push(PersistedAvatar {
                    author_id: id32(&id)?,
                    content_type,
                    data,
                    version,
                    raw,
                });
            }
        }
        let mut feeds = Vec::new();
        {
            let mut stmt =
                connection.prepare("SELECT id, url, title, blog_id, author, seed FROM feeds")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, u64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            })? {
                let (id, url, title, blog_id, author, seed) = row?;
                let mut entries = Vec::new();
                let mut e_stmt = connection.prepare(
                    "SELECT id, title, link, summary, published FROM feed_entries WHERE feed_id=?1",
                )?;
                for e in e_stmt.query_map([id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })? {
                    let (entry_id, title, link, summary, published) = e?;
                    entries.push(PersistedFeedEntry {
                        id: entry_id,
                        feed_id: id,
                        title,
                        link,
                        summary,
                        published,
                    });
                }
                feeds.push(PersistedFeed {
                    id,
                    url,
                    title,
                    blog_id: id32(&blog_id)?,
                    author: author_from_blob(&author)?,
                    seed: id32(&seed)?,
                    entries,
                });
            }
        }
        let mut introductions = Vec::new();
        {
            let mut stmt = connection.prepare("SELECT id, introducer, first, second, message, status, timestamp FROM introductions")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, u64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, u8>(5)?,
                    row.get::<_, u64>(6)?,
                ))
            })? {
                let (id, introducer, first, second, message, status, timestamp) = row?;
                introductions.push(PersistedIntroduction {
                    id,
                    introducer: id32(&introducer)?,
                    first: id32(&first)?,
                    second: id32(&second)?,
                    message,
                    status,
                    timestamp,
                });
            }
        }
        let mut introduction_sessions = Vec::new();
        {
            let mut stmt = connection.prepare("SELECT data FROM introduction_sessions")?;
            for row in stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))? {
                let data = row?;
                let value = bramble_bdf::decode_exact(&data)
                    .map_err(|error| StorageError::Format(error.to_string()))?;
                introduction_sessions.push(PersistedIntroductionSession::from_value(&value)?);
            }
        }
        let mut shares = Vec::new();
        {
            let mut stmt = connection
                .prepare("SELECT target_kind, group_id, contact_id, timestamp FROM shares")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, u64>(3)?,
                ))
            })? {
                let (target_kind, group_id, contact_id, timestamp) = row?;
                shares.push(PersistedShare {
                    target_kind,
                    group_id: id32(&group_id)?,
                    contact_id,
                    timestamp,
                });
            }
        }
        let mut sharing_invitations = Vec::new();
        {
            let mut stmt = connection.prepare("SELECT id, contact_id, target_kind, group_id, name, salt, creator, inviter, timestamp, status, creator_signature, invite_timestamp FROM sharing_invitations")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, u8>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, u64>(8)?,
                    row.get::<_, u8>(9)?,
                    row.get::<_, Option<Vec<u8>>>(10)?,
                    row.get::<_, u64>(11)?,
                ))
            })? {
                let (
                    id,
                    contact_id,
                    target_kind,
                    group_id,
                    name,
                    salt,
                    creator,
                    inviter,
                    timestamp,
                    status,
                    creator_signature,
                    invite_timestamp,
                ) = row?;
                sharing_invitations.push(PersistedSharingInvitation {
                    id: id32(&id)?,
                    contact_id,
                    target_kind,
                    group_id: id32(&group_id)?,
                    name,
                    salt,
                    creator: author_from_blob(&creator)?,
                    inviter: id32(&inviter)?,
                    timestamp,
                    status,
                    creator_signature,
                    invite_timestamp,
                });
            }
        }
        let mut sharing_states = Vec::new();
        {
            let mut stmt = connection
                .prepare("SELECT target_kind, group_id, contact_id, state FROM sharing_states")?;
            for row in stmt.query_map([], |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, u32>(2)?,
                    row.get::<_, u8>(3)?,
                ))
            })? {
                let (target_kind, group_id, contact_id, state) = row?;
                sharing_states.push(PersistedSharingState {
                    target_kind,
                    group_id: id32(&group_id)?,
                    contact_id,
                    state,
                });
            }
        }
        let next_contact_id = meta(&connection, "next_contact_id")?.unwrap_or(1) as u32;
        let next_feed_id = meta(&connection, "next_feed_id")?.unwrap_or(1);
        let next_introduction_id = meta(&connection, "next_introduction_id")?.unwrap_or(1);
        Ok(Some(PersistedState {
            identity,
            contacts,
            blogs,
            forums,
            avatars,
            feeds,
            private_groups,
            introductions,
            introduction_sessions,
            shares,
            sharing_invitations,
            sharing_states,
            next_feed_id,
            next_introduction_id,
            next_contact_id,
        }))
    }

    fn save(&self, state: &PersistedState) -> Result<(), StorageError> {
        let mut connection = self.open()?;
        let tx = connection.transaction()?;
        tx.execute_batch("DELETE FROM identity; DELETE FROM contacts; DELETE FROM messages; DELETE FROM attachments; DELETE FROM sharing_messages; DELETE FROM blogs; DELETE FROM blog_posts; DELETE FROM blog_comments; DELETE FROM forums; DELETE FROM forum_posts; DELETE FROM private_groups; DELETE FROM private_group_members; DELETE FROM private_group_messages; DELETE FROM private_group_joins; DELETE FROM avatars; DELETE FROM feeds; DELETE FROM feed_entries; DELETE FROM introductions; DELETE FROM introduction_sessions; DELETE FROM shares; DELETE FROM sharing_invitations; DELETE FROM sharing_states; DELETE FROM meta;")?;
        tx.execute("INSERT INTO identity (id, author, signature_seed, handshake_secret, created_at) VALUES (1, ?1, ?2, ?3, ?4)", params![author_value(&state.identity.author)?, state.identity.signature_seed.to_vec(), state.identity.handshake_secret.to_vec(), state.identity.created_at])?;
        for c in &state.contacts {
            tx.execute("INSERT INTO contacts (contact_id, author, local_author_id, alias, verified, added_at, auto_delete_ms, group_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![c.contact_id, author_value(&c.author)?, c.local_author_id.to_vec(), c.alias, if c.verified {1} else {0}, c.added_at, c.auto_delete_ms, c.group_id.to_vec()])?;
            for m in &c.messages {
                tx.execute("INSERT INTO messages (contact_id,id,group_id,timestamp,local,read,text,raw) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![c.contact_id, m.id.to_vec(), m.group_id.to_vec(), m.timestamp, if m.local {1} else {0}, if m.read {1} else {0}, m.text, m.raw])?;
            }
            for a in &c.attachments {
                tx.execute("INSERT INTO attachments (contact_id,id,group_id,timestamp,content_type,descriptor_length,raw) VALUES (?1,?2,?3,?4,?5,?6,?7)", params![c.contact_id, a.id.to_vec(), a.group_id.to_vec(), a.timestamp, a.content_type, a.descriptor_length, a.raw])?;
            }
            for raw in &c.sharing_raw {
                let id = bramble_crypto::hash("briar-core/relational-sharing-placeholder", &[raw])
                    .map_err(|e| StorageError::Crypto(e.to_string()))?;
                tx.execute(
                    "INSERT OR REPLACE INTO sharing_messages (contact_id,id,raw) VALUES (?1,?2,?3)",
                    params![c.contact_id, id.to_vec(), raw],
                )?;
            }
        }
        for b in &state.blogs {
            tx.execute(
                "INSERT INTO blogs (id,author,rss_feed) VALUES (?1,?2,?3)",
                params![
                    b.id.to_vec(),
                    author_value(&b.author)?,
                    if b.rss_feed { 1 } else { 0 }
                ],
            )?;
            for p in &b.posts {
                tx.execute("INSERT INTO blog_posts (blog_id,id,timestamp,text,local,read,raw) VALUES (?1,?2,?3,?4,?5,?6,?7)", params![b.id.to_vec(), p.id.to_vec(), p.timestamp, p.text, if p.local {1} else {0}, if p.read {1} else {0}, p.raw])?;
            }
            for c in &b.comments {
                tx.execute("INSERT INTO blog_comments (blog_id,id,parent_id,timestamp,text,local,read,raw) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![b.id.to_vec(), c.id.to_vec(), c.parent_id.to_vec(), c.timestamp, c.text, if c.local {1} else {0}, if c.read {1} else {0}, c.raw])?;
            }
        }
        for f in &state.forums {
            tx.execute(
                "INSERT INTO forums (id,name,salt) VALUES (?1,?2,?3)",
                params![f.id.to_vec(), f.name, f.salt],
            )?;
            for p in &f.posts {
                tx.execute("INSERT INTO forum_posts (forum_id,id,timestamp,text,parent,local,read,raw) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![f.id.to_vec(), p.id.to_vec(), p.timestamp, p.text, p.parent.map(|v| v.to_vec()), if p.local {1} else {0}, if p.read {1} else {0}, p.raw])?;
            }
        }
        for g in &state.private_groups {
            tx.execute(
                "INSERT INTO private_groups (id,name,salt,creator) VALUES (?1,?2,?3,?4)",
                params![g.id.to_vec(), g.name, g.salt, author_value(&g.creator)?],
            )?;
            for m in &g.members {
                tx.execute(
                    "INSERT INTO private_group_members (group_id,author_id) VALUES (?1,?2)",
                    params![g.id.to_vec(), m.to_vec()],
                )?;
            }
            for m in &g.messages {
                tx.execute("INSERT INTO private_group_messages (group_id,id,timestamp,text,parent,local,raw) VALUES (?1,?2,?3,?4,?5,?6,?7)", params![g.id.to_vec(), m.id.to_vec(), m.timestamp, m.text, m.parent.map(|v| v.to_vec()), if m.local {1} else {0}, m.raw])?;
            }
            for j in &g.joins {
                let id = bramble_crypto::hash("briar-core/relational-join-placeholder", &[j])
                    .map_err(|e| StorageError::Crypto(e.to_string()))?;
                tx.execute(
                    "INSERT INTO private_group_joins (group_id,id,raw) VALUES (?1,?2,?3)",
                    params![g.id.to_vec(), id.to_vec(), j],
                )?;
            }
        }
        for a in &state.avatars {
            tx.execute(
                "INSERT INTO avatars (author_id,content_type,data,version) VALUES (?1,?2,?3,?4)",
                params![a.author_id.to_vec(), a.content_type, a.data, a.version],
            )?;
        }
        for f in &state.feeds {
            tx.execute(
                "INSERT INTO feeds (id,url,title,blog_id,author,seed) VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    f.id,
                    f.url,
                    f.title,
                    f.blog_id.to_vec(),
                    author_value(&f.author)?,
                    f.seed.to_vec()
                ],
            )?;
            for e in &f.entries {
                tx.execute("INSERT INTO feed_entries (feed_id,id,title,link,summary,published) VALUES (?1,?2,?3,?4,?5,?6)", params![f.id, e.id, e.title, e.link, e.summary, e.published])?;
            }
        }
        for i in &state.introductions {
            tx.execute("INSERT INTO introductions (id,introducer,first,second,message,status,timestamp) VALUES (?1,?2,?3,?4,?5,?6,?7)", params![i.id, i.introducer.to_vec(), i.first.to_vec(), i.second.to_vec(), i.message, i.status, i.timestamp])?;
        }
        for s in &state.shares {
            tx.execute("INSERT INTO shares (target_kind,group_id,contact_id,timestamp) VALUES (?1,?2,?3,?4)", params![s.target_kind, s.group_id.to_vec(), s.contact_id, s.timestamp])?;
        }
        for i in &state.sharing_invitations {
            tx.execute("INSERT INTO sharing_invitations (id,contact_id,target_kind,group_id,name,salt,creator,inviter,timestamp,status,creator_signature,invite_timestamp) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)", params![i.id.to_vec(), i.contact_id, i.target_kind, i.group_id.to_vec(), i.name, i.salt, author_value(&i.creator)?, i.inviter.to_vec(), i.timestamp, i.status, i.creator_signature, i.invite_timestamp])?;
        }
        for s in &state.sharing_states {
            tx.execute("INSERT INTO sharing_states (target_kind,group_id,contact_id,state) VALUES (?1,?2,?3,?4)", params![s.target_kind, s.group_id.to_vec(), s.contact_id, s.state])?;
        }
        set_meta(&tx, "next_contact_id", u64::from(state.next_contact_id))?;
        set_meta(&tx, "next_feed_id", state.next_feed_id)?;
        set_meta(&tx, "next_introduction_id", state.next_introduction_id)?;
        tx.commit()?;
        Ok(())
    }
}

fn meta(connection: &Connection, key: &str) -> Result<Option<u64>, StorageError> {
    match connection.query_row("SELECT value FROM meta WHERE key=?1", [key], |row| {
        row.get::<_, u64>(0)
    }) {
        Ok(value) => Ok(Some(value)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn set_meta(connection: &Connection, key: &str, value: u64) -> Result<(), StorageError> {
    connection.execute(
        "INSERT OR REPLACE INTO meta (key,value) VALUES (?1,?2)",
        params![key, value],
    )?;
    Ok(())
}

pub(crate) fn relational_sqlcipher_store(
    path: impl AsRef<Path>,
    password: &str,
) -> Arc<dyn BriarStore> {
    Arc::new(RelationalSqlCipherStore::new(path.as_ref(), password))
}
