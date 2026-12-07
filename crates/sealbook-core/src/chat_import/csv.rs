//! A spreadsheet of messages, with the user saying which column is which.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::stamp::{date_order, written, Written};
use super::{check_size, looks_like_phone, Builder, CoreChatImport, FORMAT_CSV};
use crate::bookmark_file::{epoch_from_rfc3339, rfc3339_from_epoch};
use crate::{csv_rows, CoreChatMessage, CoreError};

/// `csv_rows` holds the text as characters, four times its size.
const MAX_CSV_BYTES: usize = 64 * 1024 * 1024;
const SELF_NAME: &str = "Me";

/// Column numbers, from 0.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
    let find = |names: &[&str]| {
        names.iter().find_map(|name| {
            headers
                .iter()
                .position(|header| header.to_lowercase().contains(name))
                .map(|index| index as u32)
        })
    };
    CoreChatCsvMapping {
        time: find(&["time", "date"]),
        sender: find(&["sender", "from", "author", "name"]),
        text: find(&["text", "message", "body", "content"]),
        conversation: find(&["conversation", "chat", "thread"]),
        direction: find(&["direction", "type"]),
        headers,
    }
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
        chats[index].push(CoreChatMessage {
            at,
            from,
            text: cell(row, Some(text_at)),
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
}
