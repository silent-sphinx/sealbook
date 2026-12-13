//! One page of an Instagram thread exported as HTML.
//!
//! Each message is a `div.pam` holding three others: the sender, the content
//! and the time. They are told apart by their place, since most of the class
//! names are generated. Times are to the minute, in a zone the page does not
//! name. Reactions are left out, as they are from the JSON export.

use super::instagram::{add_line, is_link, Read, MAX_URIS};
use super::stamp::written_with_month;
use crate::html::{decode, tokens, Piece, Tag};
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

const MESSAGE: &str = "pam";
const TITLE: &str = "_3b0d";
const REACTIONS: &str = "_tqp";

pub(super) struct Page {
    pub title: Option<String>,
    /// Oldest first.
    pub read: Vec<Read>,
    pub skipped: u32,
}

pub(super) fn is_html(text: &str) -> bool {
    text.trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with('<')
}

fn has_class(tag: &Tag, class: &str) -> bool {
    tag.attr("class")
        .is_some_and(|all| all.split_ascii_whitespace().any(|one| one == class))
}

#[derive(Default)]
struct Draft {
    /// How many of the message's own `div`s have opened.
    part: usize,
    sender: String,
    date: String,
    /// The run of text being read, up to the next `div`.
    block: String,
    /// Where the links in that run lead.
    links: Vec<String>,
    /// The element whose contents are being passed over.
    passing: Option<&'static str>,
    message: CoreChatMessage,
}

impl Draft {
    fn text(&mut self, text: &str) {
        match self.part {
            _ if self.passing.is_some() => {}
            1 => self.sender.push_str(&decode(text)),
            2 => self.block.push_str(&decode(text)),
            3 => self.date.push_str(&decode(text)),
            _ => {}
        }
    }

    fn end_block(&mut self) {
        let block = std::mem::take(&mut self.block);
        add_line(&mut self.message.text, block.trim());
        for link in std::mem::take(&mut self.links) {
            add_line(&mut self.message.text, &link);
        }
    }

    fn file(&mut self, uri: &str) {
        let media = &mut self.message.media;
        if is_link(uri) {
            self.links.push(uri.to_string());
        } else if !uri.is_empty() && media.len() < MAX_URIS && !media.iter().any(|m| m == uri) {
            media.push(uri.to_string());
        }
        self.message.kind = CoreChatMessageKind::Media;
    }

    fn tag(&mut self, tag: &Tag) {
        if let Some(name) = self.passing {
            if tag.closing && tag.name == name {
                self.passing = None;
            }
        }
        if self.part != 2 || tag.closing || self.passing == Some("ul") {
            return;
        }
        match tag.name.as_str() {
            "br" if self.passing.is_none() => self.block.push('\n'),
            "ul" if has_class(tag, REACTIONS) => self.passing = Some("ul"),
            "a" => match tag.attr("href").unwrap_or_default() {
                href if is_link(href) => self.links.push(href.to_string()),
                href if href.contains("messages/") => self.file(href),
                _ => {}
            },
            "img" | "video" | "audio" | "source" => {
                // What these hold is only shown where they cannot be played.
                match tag.name.as_str() {
                    "video" => self.passing = Some("video"),
                    "audio" => self.passing = Some("audio"),
                    _ => {}
                }
                if let Some(src) = tag.attr("src") {
                    self.file(src);
                }
            }
            _ => {}
        }
    }

    fn finish(mut self) -> Option<Read> {
        self.end_block();
        let written = written_with_month(&self.date)?;
        self.message.at = written.local(false)?;
        let sender = self.sender.trim();
        Some(Read {
            millis: written.order_key() * 1_000,
            sender: (!sender.is_empty()).then(|| sender.to_string()),
            message: self.message,
        })
    }
}

pub(super) fn read_page(html: &str) -> Result<Page, CoreError> {
    let mut page = Page {
        title: None,
        read: Vec::new(),
        skipped: 0,
    };
    let mut depth = 0usize;
    let mut title: Option<(usize, String)> = None;
    let mut draft: Option<(usize, Draft)> = None;
    for piece in tokens(html) {
        let tag = match &piece {
            Piece::Text(text) => {
                if let Some((_, draft)) = &mut draft {
                    draft.text(text);
                } else if let Some((_, title)) = &mut title {
                    title.push_str(&decode(text));
                }
                continue;
            }
            Piece::Tag(tag) => tag,
        };
        if tag.name != "div" {
            if let Some((_, draft)) = &mut draft {
                draft.tag(tag);
            }
            continue;
        }
        if !tag.closing {
            depth += 1;
            if let Some((top, draft)) = &mut draft {
                draft.end_block();
                draft.part += usize::from(depth == *top + 1);
            } else if has_class(tag, MESSAGE) {
                draft = Some((depth, Draft::default()));
            } else if page.title.is_none() && title.is_none() && has_class(tag, TITLE) {
                title = Some((depth, String::new()));
            }
            continue;
        }
        if let Some((_, draft)) = &mut draft {
            draft.end_block();
        }
        if let Some((_, draft)) = draft.take_if(|(top, _)| *top >= depth) {
            match draft.finish() {
                Some(read) => page.read.push(read),
                None => page.skipped = page.skipped.saturating_add(1),
            }
            // One more than the cap, for the caller to see it was passed.
            if page.read.len() > super::CHAT_IMPORT_MAX_MESSAGES {
                break;
            }
        }
        if let Some((_, text)) = title.take_if(|(top, _)| *top >= depth) {
            let text = text.trim();
            page.title = (!text.is_empty()).then(|| text.to_string());
        }
        depth = depth.saturating_sub(1);
    }
    if page.read.is_empty() {
        if page.skipped > 0 {
            return Err(CoreError::malformed(
                "the dates in this Instagram export cannot be read: export it again as JSON, or \
                 with your account in English",
            ));
        }
        if page.title.is_none() {
            return Err(CoreError::malformed(
                "this Instagram page is not laid out in a way that can be read: export it again as \
                 JSON",
            ));
        }
    }
    let first = page.read.first().map(|read| read.millis);
    let last = page.read.last().map(|read| read.millis);
    // Newest first unless the times say otherwise, as in the JSON export.
    if first >= last {
        page.read.reverse();
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::super::{instagram_parse, CoreInstagramThread, FORMAT_INSTAGRAM};
    use super::*;

    fn message(sender: &str, content: &str, date: &str) -> String {
        format!(
            r#"<div class="pam _3-95 _2ph- _2lej uiBoxWhite noborder"><div class="_3-95 _2pim _2lek _2lel">{sender}</div><div class="_3-95 _2let"><div>{content}</div></div><div class="_3-94 _2lem">{date}</div></div>"#
        )
    }

    fn text(sender: &str, text: &str, date: &str) -> String {
        let content = format!("<div></div><div>{text}</div><div></div><div></div>");
        message(sender, &content, date)
    }

    fn page(title: &str, messages: &[String]) -> String {
        format!(
            r#"<html><head><base href="../../../"></base><style type="text/css">a > b {{}}</style><title>{title}</title></head><body><div class="_li"><div class="_3b0c"><div class="_3b0d">{title}</div></div><div class="_4t5n" role="main">{}</div></div></body></html>"#,
            messages.concat()
        )
    }

    fn thread(folder: &str, files: Vec<String>) -> CoreInstagramThread {
        CoreInstagramThread {
            folder: folder.into(),
            files,
        }
    }

    #[test]
    fn reads_text_shares_and_files() {
        let reactions = r#"<div><ul class="_tqp"><li>LIKED</li><li>Sam</li></ul></div>"#;
        let html = page(
            "Anna &amp; co",
            &[
                message(
                    "Anna",
                    &format!(
                        r#"<div></div><div></div><div></div><div></div><div><div><video src="messages/inbox/anna_1/videos/v.mp4" controls="1"><a href="messages/inbox/anna_1/videos/v.mp4"><div>Click for video</div><img></a></video></div></div>{reactions}"#
                    ),
                    "Jan 05, 2021, 12:04 am",
                ),
                message(
                    "Sam",
                    r#"<div></div><div></div><div></div><div></div><div><div><a href="messages/inbox/anna_1/photos/a.jpg"><img src="messages/inbox/anna_1/photos/a.jpg"></a></div></div>"#,
                    "Jan 04, 2021, 12:04 pm",
                ),
                message(
                    "Anna",
                    r#"<div></div><div></div><div><div><div>look</div><div>anna.example</div><div><a href="https://example.com/p/1?a=1&amp;b=2">https://example.com/p/1?a=1&amp;b=2</a></div></div></div><div></div>"#,
                    "Jan 03, 2021, 3:04 pm",
                ),
                text(
                    "Sam",
                    "it&#039;s &lt;div&gt;<br>two &#x1F600;",
                    "Dec 31, 2020, 11:59 pm",
                ),
                text("Sam", "lost", "Feb 30, 2020, 1:00 pm"),
            ],
        );
        let import = instagram_parse(&[thread("inbox/anna_1", vec![html])], None).unwrap();
        assert_eq!(import.skipped, 1);
        let chat = &import.chats[0];
        assert_eq!(
            (chat.format.as_str(), chat.key.as_str(), chat.title.as_str()),
            (FORMAT_INSTAGRAM, "anna_1", "Anna & co")
        );
        let read: Vec<_> = chat
            .messages
            .iter()
            .map(|m| (m.at.as_str(), m.text.as_str(), m.media.join(" ")))
            .collect();
        assert_eq!(
            read,
            [
                (
                    "2020-12-31T23:59:00",
                    "it's <div>\ntwo \u{1f600}",
                    String::new()
                ),
                (
                    "2021-01-03T15:04:00",
                    "look\nanna.example\nhttps://example.com/p/1?a=1&b=2",
                    String::new()
                ),
                (
                    "2021-01-04T12:04:00",
                    "",
                    "inbox/anna_1/photos/a.jpg".into()
                ),
                (
                    "2021-01-05T00:04:00",
                    "",
                    "inbox/anna_1/videos/v.mp4".into()
                ),
            ]
        );
        assert_eq!(chat.messages[1].kind, CoreChatMessageKind::Text);
        assert_eq!(chat.messages[3].kind, CoreChatMessageKind::Media);
        assert_eq!(chat.participants.len(), 2);
    }

    #[test]
    fn messages_of_one_minute_keep_their_order() {
        let minute = "Jan 05, 2021, 3:04 pm";
        let newer = [
            text("Anna", "5", "Jan 06, 2021, 3:04 pm"),
            text("Anna", "4", minute),
            text("Anna", "3", minute),
        ];
        let older = [
            text("Anna", "2", minute),
            text("Anna", "1", "Jan 04, 2021, 3:04 pm"),
        ];
        let mut oldest_first = [newer.to_vec(), older.to_vec()].concat();
        oldest_first.reverse();
        for files in [
            vec![page("Anna", &newer), page("Anna", &older)],
            vec![page("Anna", &older), page("Anna", &newer)],
            vec![page("Anna", &oldest_first)],
        ] {
            let import = instagram_parse(&[thread("inbox/anna_1", files)], None).unwrap();
            let texts: Vec<&str> = import.chats[0]
                .messages
                .iter()
                .map(|m| m.text.as_str())
                .collect();
            assert_eq!(texts, ["1", "2", "3", "4", "5"]);
        }
    }

    #[test]
    fn the_holder_is_the_name_in_most_threads() {
        let day = "Jan 05, 2021, 3:04 pm";
        let of = |folder: &str, names: &[&str]| {
            let messages: Vec<String> = names.iter().map(|name| text(name, "hi", day)).collect();
            thread(folder, vec![page(folder, &messages)])
        };
        let own = |threads: &[CoreInstagramThread]| -> Vec<String> {
            let import = instagram_parse(threads, None).unwrap();
            let people = import.chats.into_iter().flat_map(|chat| chat.participants);
            people.filter(|p| p.is_self).map(|p| p.name).collect()
        };
        let unanswered = of("inbox/cy_3", &["Cy"]);
        let threads = [
            of("inbox/anna_1", &["Anna", "Sam"]),
            of("inbox/bo_2", &["Bo", "Sam"]),
            unanswered.clone(),
        ];
        assert_eq!(own(&threads), ["Sam", "Sam"]);
        let tied = [
            of("inbox/anna_1", &["Anna", "Sam"]),
            of("inbox/both_2", &["Anna", "Sam"]),
            unanswered,
        ];
        assert!(own(&tied).is_empty());
    }

    #[test]
    fn a_page_that_cannot_be_read_is_an_error() {
        let parse =
            |html: &str| instagram_parse(&[thread("inbox/anna_1", vec![html.into()])], None);
        assert!(parse("<html><body><p>hello</p></body></html>").is_err());
        assert!(parse(&page("Anna", &[text("Anna", "hi", "5 janv. 2021 15:04")])).is_err());
        assert!(parse(&page("Anna", &[])).unwrap().chats.is_empty());
        let whole = page("Anna", &[text("Anna", "hi", "Jan 05, 2021, 3:04 pm")]);
        for end in 0..whole.len() {
            let _ = parse(&whole[..end]);
        }
        let _ = parse(&format!("</div></div>{whole}"));
    }
}
