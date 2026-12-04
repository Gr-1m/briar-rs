//! Minimal RSS 2.0 / Atom parser for the platform-supplied feed documents.

use quick_xml::escape::unescape;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use briar_api::{BriarError, FeedEntry, FeedId, MAX_FEED_ENTRIES};

struct Builder {
    id: Option<String>,
    title: String,
    link: Option<String>,
    summary: String,
    published: Option<String>,
}

impl Builder {
    fn new() -> Self {
        Self {
            id: None,
            title: String::new(),
            link: None,
            summary: String::new(),
            published: None,
        }
    }

    fn finish(self, feed_id: FeedId, index: usize) -> FeedEntry {
        let trim = |value: String| value.trim().to_owned();
        FeedEntry {
            id: self
                .id
                .map(trim)
                .or_else(|| self.link.as_ref().map(|link| link.trim().to_owned()))
                .unwrap_or_else(|| format!("{}:{index}", feed_id.get())),
            feed_id,
            title: trim(self.title),
            link: self.link.map(trim),
            summary: trim(self.summary),
            published: self.published.map(trim),
        }
    }
}

/// Parses an RSS 2.0 or Atom document. Only the fields exposed by the UI
/// contract are extracted; unknown elements are ignored.
pub(crate) fn parse_feed(feed_id: FeedId, document: &str) -> Result<Vec<FeedEntry>, BriarError> {
    let mut reader = Reader::from_str(document);
    let mut stack: Vec<String> = Vec::new();
    let mut current: Option<Builder> = None;
    let mut entries = Vec::new();

    loop {
        let event = reader
            .read_event()
            .map_err(|error| BriarError::InvalidArgument(format!("feed XML: {error}")))?;
        match event {
            Event::Eof => break,
            Event::Start(element) => {
                let name = local_name(&element);
                if name == "item" || name == "entry" {
                    current = Some(Builder::new());
                } else if let Some(builder) = current.as_mut() {
                    if name == "link" {
                        capture_link(&element, builder)?;
                    }
                }
                stack.push(name);
            }
            Event::Empty(element) => {
                if current.is_some() && local_name(&element) == "link" {
                    if let Some(builder) = current.as_mut() {
                        capture_link(&element, builder)?;
                    }
                }
            }
            Event::Text(text) => {
                if let Some(builder) = current.as_mut() {
                    let name = stack.last().map(String::as_str).unwrap_or_default();
                    let value = text
                        .decode()
                        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                    let value = unescape(&value)
                        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                    append_field(name, &value, builder);
                }
            }
            Event::CData(data) => {
                if let Some(builder) = current.as_mut() {
                    let name = stack.last().map(String::as_str).unwrap_or_default();
                    let value = data
                        .decode()
                        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                    append_field(name, &value, builder);
                }
            }
            Event::GeneralRef(reference) => {
                if let Some(builder) = current.as_mut() {
                    let name = stack.last().map(String::as_str).unwrap_or_default();
                    let value = reference
                        .decode()
                        .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
                    let value = resolve_entity(&value)?;
                    append_field(name, &value, builder);
                }
            }
            Event::End(element) => {
                let name = local_name_bytes(element.local_name().as_ref());
                if name == "item" || name == "entry" {
                    if let Some(builder) = current.take() {
                        if entries.len() >= MAX_FEED_ENTRIES {
                            return Err(BriarError::InvalidArgument(format!(
                                "feed contains more than {MAX_FEED_ENTRIES} entries"
                            )));
                        }
                        entries.push(builder.finish(feed_id, entries.len()));
                    }
                }
                stack.pop();
            }
            _ => {}
        }
    }

    Ok(entries)
}

fn append_field(name: &str, value: &str, builder: &mut Builder) {
    if value.is_empty() {
        return;
    }
    match name {
        "title" => append(&mut builder.title, value),
        "description" | "summary" | "content" => append(&mut builder.summary, value),
        "pubDate" | "published" | "updated" => {
            if builder.published.is_none() {
                builder.published = Some(value.to_owned());
            }
        }
        "guid" | "id" => {
            if builder.id.is_none() {
                builder.id = Some(value.to_owned());
            }
        }
        "link" if builder.link.is_none() => builder.link = Some(value.to_owned()),
        _ => {}
    }
}

fn append(target: &mut String, value: &str) {
    target.push_str(value);
}

fn resolve_entity(entity: &str) -> Result<String, BriarError> {
    let value = match entity {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        numeric if numeric.starts_with("#x") || numeric.starts_with("#X") => {
            let code = u32::from_str_radix(&numeric[2..], 16)
                .map_err(|_| BriarError::InvalidArgument("invalid character reference".into()))?;
            char::from_u32(code)
                .ok_or_else(|| BriarError::InvalidArgument("invalid character reference".into()))?
        }
        numeric if numeric.starts_with('#') => {
            let code = numeric[1..]
                .parse::<u32>()
                .map_err(|_| BriarError::InvalidArgument("invalid character reference".into()))?;
            char::from_u32(code)
                .ok_or_else(|| BriarError::InvalidArgument("invalid character reference".into()))?
        }
        _ => return Err(BriarError::InvalidArgument("unknown XML entity".into())),
    };
    Ok(value.to_string())
}

fn capture_link(element: &BytesStart<'_>, builder: &mut Builder) -> Result<(), BriarError> {
    for attribute in element.attributes().flatten() {
        if attribute.key.local_name().as_ref() == b"href" && builder.link.is_none() {
            let value = attribute
                .unescape_value()
                .map_err(|error| BriarError::InvalidArgument(error.to_string()))?;
            builder.link = Some(value.into_owned());
        }
    }
    Ok(())
}

fn local_name(element: &BytesStart<'_>) -> String {
    local_name_bytes(element.local_name().as_ref())
}

fn local_name_bytes(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rss_items() {
        let xml = r#"<?xml version="1.0"?>
            <rss version="2.0"><channel><title>Feed</title>
              <item><title>One &amp; Two</title><link>https://example/1</link>
                <description>Summary</description><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate>
                <guid>guid-1</guid></item>
              <item><title>Two</title><link>https://example/2</link></item>
            </channel></rss>"#;
        let entries = parse_feed(FeedId::new(7), xml).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "guid-1");
        assert_eq!(entries[0].title, "One & Two");
        assert_eq!(entries[0].link.as_deref(), Some("https://example/1"));
        assert_eq!(entries[0].summary, "Summary");
        assert_eq!(entries[1].summary, "");
    }

    #[test]
    fn parses_atom_entries_with_href_links() {
        let xml = r#"<feed xmlns="http://www.w3.org/2005/Atom">
            <entry><id>urn:1</id><title>Atom One</title>
              <link href="https://example/atom"/><summary>Atom summary</summary>
              <updated>2024-01-01T00:00:00Z</updated></entry>
          </feed>"#;
        let entries = parse_feed(FeedId::new(8), xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "urn:1");
        assert_eq!(entries[0].link.as_deref(), Some("https://example/atom"));
        assert_eq!(entries[0].title, "Atom One");
    }
}
