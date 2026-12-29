//! A spreadsheet of messages, with the user saying which column is which.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::stamp::{date_order, written, Written};
use super::{check_size, looks_like_phone, Builder, CoreChatImport, FORMAT_CSV};
use crate::bookmark_file::{epoch_from_rfc3339, rfc3339_from_epoch};
use crate::{csv_rows, CoreChatMessage, CoreChatMessageKind, CoreError};

/// `csv_rows` holds the text as characters, four times its size.
const MAX_CSV_BYTES: usize = 64 * 1024 * 1024;
const SELF_NAME: &str = "Me";

/// Column numbers, from 0.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatCsvMapping {
    /// The header row, for the user to choose from.
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<u32>,
    /// A column saying whether each message was sent or received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<u32>,
    /// A column naming each message's files, with `;` between several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_path: Option<u32>,
    /// A column saying whether each message had a file, for one that is not named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_media: Option<u32>,
}

/// The header row and the columns its names suggest.
pub fn chat_csv_headers(text: &str) -> CoreChatCsvMapping {
    // Only the start is needed, and the file may be large.
    let mut end = text.len().min(64 * 1024);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let headers = csv_rows(text[..end].trim_start_matches('\u{feff}'))
        .into_iter()
        .next()
        .unwrap_or_default();
    let find = |names: &[&str], taken: &[Option<u32>]| {
        names.iter().find_map(|name| {
            headers
                .iter()
                .enumerate()
                .map(|(index, header)| (Some(index as u32), header))
                .find(|(index, header)| {
                    !taken.contains(index) && header.to_lowercase().contains(name)
                })
                .and_then(|(index, _)| index)
        })
    };
    let has_media = find(
        &[
            "has media",
            "has_media",
            "has attachment",
            "has_attachment",
            "type",
        ],
        &[],
    );
    let media_path = find(&["path", "file", "attachment", "media"], &[has_media]);
    CoreChatCsvMapping {
        time: find(&["time", "date"], &[]),
        // "name" is also in "filename".
        sender: find(
            &["sender", "from", "author", "name"],
            &[has_media, media_path],
        ),
        text: find(&["text", "message", "body", "content"], &[]),
        conversation: find(&["conversation", "chat", "thread"], &[]),
        direction: find(&["direction", "type"], &[]),
        media_path,
        has_media,
        headers,
    }
}

/// The files a cell names, written as paths with `/` whatever system the
/// spreadsheet came from.
fn media_names(cell: &str) -> Vec<String> {
    cell.split(';')
        .map(|name| name.trim().replace('\\', "/"))
        .map(|name| name.trim_start_matches("./").to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

/// "media" is what Sealbook's own export writes in its type column.
fn says_media(cell: &str) -> bool {
    matches!(
        cell.to_lowercase().as_str(),
        "yes" | "y" | "true" | "1" | "x" | "media"
    )
}

enum Time {
    Fixed(String),
    Written(Written),
}

fn time(cell: &str) -> Option<Time> {
    let cell = cell.trim();
    if cell.len() >= 9 && cell.bytes().all(|b| b.is_ascii_digit()) {
        let number: i64 = cell.parse().ok()?;
        // Thirteen digits is milliseconds.
        let seconds = if cell.len() >= 13 {
            number / 1000
        } else {
            number
        };
        return rfc3339_from_epoch(seconds).map(Time::Fixed);
    }
    let has_zone = cell.ends_with('Z')
        || cell
            .get(10..)
            .is_some_and(|rest| rest.contains('+') || rest.contains('-'));
    if has_zone && cell.contains('T') && epoch_from_rfc3339(cell).is_some() {
        return Some(Time::Fixed(cell.to_string()));
    }
    written(cell).map(Time::Written)
}

pub fn chat_csv_parse(
    text: &str,
    mapping: &CoreChatCsvMapping,
    title: &str,
    day_first: bool,
) -> Result<CoreChatImport, CoreError> {
    check_size(text, MAX_CSV_BYTES)?;
    let (Some(time_at), Some(text_at)) = (mapping.time, mapping.text) else {
        return Err(CoreError::malformed("choose the time and message columns"));
    };
    let rows = csv_rows(text.trim_start_matches('\u{feff}'));
    let cell = |row: &Vec<String>, at: Option<u32>| -> String {
        at.and_then(|at| row.get(at as usize))
            .map(|value| value.trim().to_string())
            .unwrap_or_default()
    };
    let mut import = CoreChatImport::default();
    let mut read = Vec::new();
    for row in rows.iter().skip(1) {
        match time(&cell(row, Some(time_at))) {
            Some(at) => read.push((at, row)),
            None => import.skipped += 1,
        }
    }
    let (day_first, ambiguous) = date_order(
        read.iter().filter_map(|(at, _)| match at {
            Time::Written(written) => Some(written),
            Time::Fixed(_) => None,
        }),
        day_first,
    );
    import.date_order_ambiguous = ambiguous;

    let mut chats: Vec<Builder> = Vec::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for (at, row) in read {
        let at = match at {
            Time::Fixed(at) => at,
            Time::Written(written) => match written.local(day_first) {
                Some(at) => at,
                None => {
                    import.skipped += 1;
                    continue;
                }
            },
        };
        let mut name = cell(row, mapping.conversation);
        if name.is_empty() {
            name = title.to_string();
        }
        let index = *by_name.entry(name.clone()).or_insert_with(|| {
            chats.push(Builder::new(FORMAT_CSV, &name, &name));
            chats.len() - 1
        });
        let sent = matches!(
            cell(row, mapping.direction).to_lowercase().as_str(),
            "sent" | "out" | "outgoing" | "outbound"
        );
        let sender = cell(row, mapping.sender);
        let from = if sent {
            chats[index].participant("\0self", SELF_NAME, &[], true)
        } else if sender.is_empty() {
            None
        } else {
            let addresses: &[&str] = if looks_like_phone(&sender) || sender.contains('@') {
                &[&sender]
            } else {
                &[]
            };
            chats[index].participant(&sender, &sender, addresses, false)
        };
        let media = media_names(&cell(row, mapping.media_path));
        let kind = if !media.is_empty() || says_media(&cell(row, mapping.has_media)) {
            CoreChatMessageKind::Media
        } else {
            CoreChatMessageKind::Text
        };
        chats[index].push(CoreChatMessage {
            at,
            from,
            kind,
            text: cell(row, Some(text_at)),
            media,
            ..Default::default()
        })?;
    }
    import.chats = chats.into_iter().map(|c| c.sorted().build()).collect();
    Ok(import)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_columns_splits_conversations_and_orders_by_time() {
        let text = "Date,Chat,From,Message,Direction\n\
            13/01/2024 10:05,Anna,Anna,\"second, quoted\",received\n\
            13/01/2024 10:00,Anna,,first,sent\n\
            2024-01-14T09:00:00Z,Bo,bo@example.com,hi,\n\
            not a date,Bo,Bo,lost,\n";
        let mapping = chat_csv_headers(text);
        assert_eq!(
            (mapping.time, mapping.conversation, mapping.sender),
            (Some(0), Some(1), Some(2))
        );
        assert_eq!((mapping.text, mapping.direction), (Some(3), Some(4)));
        let import = chat_csv_parse(text, &mapping, "Export", false).unwrap();
        assert_eq!(import.skipped, 1);
        assert!(!import.date_order_ambiguous);
        let anna = &import.chats[0];
        assert_eq!(anna.messages[0].text, "first");
        assert_eq!(anna.messages[0].seq, 1);
        assert_eq!(anna.messages[1].text, "second, quoted");
        assert!(anna.participants.iter().any(|p| p.is_self));
        assert_eq!(
            import.chats[1].participants[0].addresses,
            ["bo@example.com"]
        );
        assert!(chat_csv_parse(text, &CoreChatCsvMapping::default(), "x", true).is_err());
    }

    #[test]
    fn guesses_the_media_columns_without_taking_a_file_name_for_a_sender() {
        let guess = |header: &str| {
            let mapping = chat_csv_headers(header);
            (mapping.sender, mapping.media_path, mapping.has_media)
        };
        assert_eq!(
            guess("Time,Sender,Text,Conversation,Direction,Media path,Has media\n"),
            (Some(1), Some(5), Some(6))
        );
        assert_eq!(
            guess("time,text,has_attachment,attachment"),
            (None, Some(3), Some(2))
        );
        assert_eq!(guess("time,text,filename"), (None, Some(2), None));
        assert_eq!(
            guess("time,sender,type,text,files"),
            (Some(1), Some(4), Some(2))
        );
        assert_eq!(guess("time,sender,text"), (Some(1), None, None));
    }

    #[test]
    fn a_row_names_its_files_or_only_says_it_had_one() {
        let text = "Time,Sender,Text,Media path,Has media\n\
            2024-01-13T10:00:00Z,Anna,one,media/a.jpg,yes\n\
            2024-01-13T10:01:00Z,Anna,several, ./a.jpg; media\\b.mp4 ;,\n\
            2024-01-13T10:02:00Z,Anna,named anyway,c.jpg,no\n\
            2024-01-13T10:03:00Z,Anna,,,TRUE\n\
            2024-01-13T10:04:00Z,Anna,none,,no\n";
        let import = chat_csv_parse(text, &chat_csv_headers(text), "Anna", true).unwrap();
        let read: Vec<(Vec<&str>, bool)> = import.chats[0]
            .messages
            .iter()
            .map(|message| {
                (
                    message.media.iter().map(String::as_str).collect(),
                    message.kind == CoreChatMessageKind::Media,
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                (vec!["media/a.jpg"], true),
                (vec!["a.jpg", "media/b.mp4"], true),
                (vec!["c.jpg"], true),
                (vec![], true),
                (vec![], false),
            ]
        );
    }

    #[test]
    fn a_mapping_stored_before_the_media_columns_still_reads() {
        let stored = r#"{"headers":["Time","Text"],"time":0,"text":1}"#;
        let mapping: CoreChatCsvMapping = serde_json::from_str(stored).unwrap();
        assert_eq!((mapping.media_path, mapping.has_media), (None, None));
        assert_eq!(serde_json::to_string(&mapping).unwrap(), stored);
    }
}
