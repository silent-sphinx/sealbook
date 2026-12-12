//! WhatsApp's "Export chat" text, from Android and iOS.

use super::stamp::{date_order, written, Written};
use super::{check_size, looks_like_phone, Builder, CoreChatImport, FORMAT_WHATSAPP};
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

/// Marks iOS and Android put around names, stamps and notices.
const MARKS: [char; 3] = ['\u{200e}', '\u{200f}', '\u{feff}'];
const ATTACHED_PREFIX: &str = "<attached: ";
const ATTACHED_SUFFIX: &str = " (file attached)";
const EDITED_SUFFIX: &str = "<This message was edited>";

struct Raw<'a> {
    at: Written,
    sender: Option<&'a str>,
    /// Its lines as the file holds them, and how many.
    body: &'a str,
    lines: usize,
}

/// The stamp and the rest of a line that starts a message.
fn header(line: &str) -> Option<(Written, &str)> {
    let line = line.trim_start_matches(MARKS);
    let (stamp, rest) = match line.strip_prefix('[') {
        Some(inner) => inner.split_once("] ")?,
        None => line.split_once(" - ")?,
    };
    Some((written(stamp)?, rest))
}

/// The chat's name, from `WhatsApp Chat with X.txt` or `WhatsApp Chat - X.zip`.
pub fn whatsapp_title(file_name: &str) -> Option<String> {
    let name = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    ["WhatsApp Chat with ", "WhatsApp Chat - "]
        .iter()
        .find_map(|prefix| stem.strip_prefix(prefix))
        .map(|title| title.trim().to_string())
        .filter(|title| !title.is_empty())
}

fn read(raw: &Raw<'_>) -> CoreChatMessage {
    let mut lines: Vec<&str> = raw
        .body
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line).trim_matches(MARKS))
        .collect();
    let mut message = CoreChatMessage::default();
    if let Some(last) = lines.last_mut() {
        if let Some(kept) = last.strip_suffix(EDITED_SUFFIX) {
            *last = kept.trim_end_matches(MARKS).trim_end();
            message.edited = true;
        }
    }
    let first = lines.first().copied().unwrap_or_default();
    // A caption can precede the iOS marker on its line.
    let ios = first.find(ATTACHED_PREFIX).and_then(|start| {
        let name = first[start + ATTACHED_PREFIX.len()..].strip_suffix('>')?;
        Some((first[..start].trim_end_matches(MARKS).trim_end(), name))
    });
    if let Some((caption, name)) = ios {
        message.kind = CoreChatMessageKind::Media;
        message.media.push(name.to_string());
        lines[0] = caption;
    } else if let Some(name) = first.strip_suffix(ATTACHED_SUFFIX) {
        message.kind = CoreChatMessageKind::Media;
        message.media.push(name.trim_matches(MARKS).to_string());
        lines.remove(0);
    } else if lines.len() == 1 {
        let marked = raw.body.starts_with(MARKS);
        match first {
            "<Media omitted>" => message.kind = CoreChatMessageKind::Media,
            "This message was deleted" | "You deleted this message" => {
                message.kind = CoreChatMessageKind::Deleted
            }
            _ if marked && first.ends_with(" omitted") => message.kind = CoreChatMessageKind::Media,
            // iOS gives its notices a sender, the chat itself.
            _ if marked && first.contains("end-to-end encrypted") => {
                message.kind = CoreChatMessageKind::System
            }
            _ => {}
        }
    }
    message.text = lines.join("\n").trim().to_string();
    if raw.sender.is_none() {
        message.kind = CoreChatMessageKind::System;
    }
    message
}

/// `day_first` settles dates the file itself leaves open.
pub fn whatsapp_parse(
    text: &str,
    file_name: &str,
    day_first: bool,
) -> Result<CoreChatImport, CoreError> {
    check_size(text, super::CHAT_IMPORT_MAX_BYTES)?;
    let mut raws: Vec<Raw<'_>> = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        match header(line) {
            Some((at, rest)) => {
                let (sender, body) = match rest.split_once(": ") {
                    Some((sender, body)) => (Some(sender.trim_matches(MARKS)), body),
                    None => (None, rest),
                };
                raws.push(Raw {
                    at,
                    sender,
                    body,
                    lines: 1,
                });
            }
            None => match raws.last_mut() {
                // Bounded here as well as at the cap, so one endless message
                // cannot grow a list without limit.
                Some(raw) if raw.lines < 10_000 => {
                    let start = raw.body.as_ptr() as usize - text.as_ptr() as usize;
                    let end = line.as_ptr() as usize - text.as_ptr() as usize + line.len();
                    raw.body = &text[start..end];
                    raw.lines += 1;
                }
                _ if line.trim().is_empty() => {}
                _ => skipped += 1,
            },
        }
        if raws.len() > super::CHAT_IMPORT_MAX_MESSAGES {
            return Err(CoreError::malformed("the export has too many messages"));
        }
    }
    if raws.is_empty() {
        return Err(CoreError::malformed("this is not a WhatsApp chat export"));
    }

    let (day_first, ambiguous) = date_order(raws.iter().map(|raw| &raw.at), day_first);
    let title = whatsapp_title(file_name);
    let mut chat = Builder::new(FORMAT_WHATSAPP, "", "");
    for raw in &raws {
        let Some(at) = raw.at.local(day_first) else {
            skipped += 1;
            continue;
        };
        let mut message = read(raw);
        message.at = at;
        if message.kind != CoreChatMessageKind::System {
            if let Some(name) = raw.sender {
                let addresses: &[&str] = if looks_like_phone(name) { &[name] } else { &[] };
                message.from = chat.participant(name, name, addresses, false);
            }
        }
        chat.push(message)?;
    }
    let title = title.unwrap_or_else(|| {
        let mut names = chat.participant_names();
        names.truncate(4);
        names.join(", ")
    });
    let mut chat = chat.build();
    chat.key = title.clone();
    chat.title = title;
    Ok(CoreChatImport {
        chats: vec![chat],
        skipped,
        date_order_ambiguous: ambiguous,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_android_export() {
        let text = "31/12/2023, 23:58 - Messages and calls are end-to-end encrypted.\n\
            31/12/2023, 23:59 - Anna: Happy new year\nsee you: soon\n\
            01/01/2024, 00:01 - +44 7700 900123: IMG-0001.jpg (file attached)\nthe fireworks\n\
            01/01/2024, 00:02 - Anna: <Media omitted>\n\
            01/01/2024, 00:03 - Anna: ok <This message was edited>\n";
        let import = whatsapp_parse(text, "WhatsApp Chat with Anna.txt", false).unwrap();
        assert!(!import.date_order_ambiguous);
        let chat = &import.chats[0];
        assert_eq!(chat.title, "Anna");
        assert_eq!(chat.participants.len(), 2);
        assert_eq!(chat.participants[1].addresses, ["+44 7700 900123"]);
        let m = &chat.messages;
        assert_eq!(m[0].kind, CoreChatMessageKind::System);
        assert_eq!(m[1].at, "2023-12-31T23:59:00");
        assert_eq!(m[1].text, "Happy new year\nsee you: soon");
        assert_eq!(m[2].media, ["IMG-0001.jpg"]);
        assert_eq!(m[2].text, "the fireworks");
        assert_eq!(m[3].kind, CoreChatMessageKind::Media);
        assert!(m[4].edited);
        assert_eq!(m[4].text, "ok");
    }

    #[test]
    fn reads_an_ios_export_with_a_twelve_hour_clock() {
        let text =
            "\u{200e}[1/2/24, 12:05:09\u{202f}AM] Anna: \u{200e}<attached: 00000001-PHOTO.jpg>\r\n\
            [1/2/24, 1:00:00 PM] Anna: \u{200e}image omitted\r\n";
        let import = whatsapp_parse(text, "_chat.txt", false).unwrap();
        assert!(import.date_order_ambiguous);
        let chat = &import.chats[0];
        assert_eq!(chat.title, "Anna");
        assert_eq!(chat.messages[0].at, "2024-01-02T00:05:09");
        assert_eq!(chat.messages[0].media, ["00000001-PHOTO.jpg"]);
        assert_eq!(chat.messages[1].at, "2024-01-02T13:00:00");
        assert_eq!(chat.messages[1].kind, CoreChatMessageKind::Media);
        let day_first = whatsapp_parse(text, "_chat.txt", true).unwrap();
        assert_eq!(day_first.chats[0].messages[0].at, "2024-02-01T00:05:09");
    }

    #[test]
    fn refuses_other_text_and_cuts_a_long_message() {
        assert!(whatsapp_parse("hello", "a.txt", true).is_err());
        let text = format!("31/12/2023, 23:59 - A: {}", "é".repeat(50_000));
        let import = whatsapp_parse(&text, "a.txt", true).unwrap();
        let kept = &import.chats[0].messages[0].text;
        assert!(kept.len() <= super::super::CHAT_IMPORT_MAX_TEXT_BYTES);
        assert!(kept.ends_with("[cut]"));
    }

    #[test]
    fn windows_line_endings_and_blank_lines_are_kept_inside_a_message() {
        let text = "31/12/2023, 23:59 - Anna: \r\nfirst\r\n\r\nsecond\r\n\
                    01/01/2024, 00:01 - Anna: next\r\n";
        let import = whatsapp_parse(text, "x.txt", true).unwrap();
        let texts: Vec<&str> = import.chats[0]
            .messages
            .iter()
            .map(|message| message.text.as_str())
            .collect();
        assert_eq!(texts, ["first\n\nsecond", "next"]);
    }
}
