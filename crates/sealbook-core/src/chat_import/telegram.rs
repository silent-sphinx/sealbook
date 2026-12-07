//! Telegram Desktop's `result.json`, for one chat or a whole account.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::{check_size, Builder, CoreChatImport, FORMAT_TELEGRAM};
use crate::bookmark_file::rfc3339_from_epoch;
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

/// An id Telegram writes as a number or a string.
fn scalar(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Plain text from a string or a list of strings and formatted runs.
fn plain(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(runs)) => runs
            .iter()
            .filter_map(|run| run.as_str().or_else(|| run.get("text")?.as_str()))
            .collect(),
        _ => String::new(),
    }
}

fn time(object: &Map<String, Value>) -> Option<String> {
    scalar(object.get("date_unixtime"))
        .and_then(|seconds| seconds.parse().ok())
        .and_then(rfc3339_from_epoch)
        .or_else(|| string(object, "date").map(ToOwned::to_owned))
}

fn chat(
    object: &Map<String, Value>,
    own: Option<&str>,
    skipped: &mut u32,
) -> Result<Option<super::CoreImportedChat>, CoreError> {
    let title = string(object, "name").unwrap_or("Saved messages");
    let key = scalar(object.get("id")).unwrap_or_else(|| title.to_string());
    let mut builder = Builder::new(FORMAT_TELEGRAM, &key, title);
    let mut seqs: HashMap<String, u64> = HashMap::new();
    let entries = object.get("messages").and_then(Value::as_array);
    for entry in entries.into_iter().flatten() {
        let Some((entry, at)) = entry.as_object().and_then(|e| Some((e, time(e)?))) else {
            *skipped += 1;
            continue;
        };
        let mut message = CoreChatMessage {
            at,
            ..Default::default()
        };
        if string(entry, "type") == Some("service") {
            message.kind = if string(entry, "action") == Some("phone_call") {
                CoreChatMessageKind::Call
            } else {
                CoreChatMessageKind::System
            };
            let words = [
                string(entry, "actor").unwrap_or_default().to_string(),
                string(entry, "action")
                    .unwrap_or_default()
                    .replace('_', " "),
                plain(entry.get("text")),
            ];
            message.text = words
                .iter()
                .filter(|w| !w.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
        } else {
            message.text = plain(entry.get("text"));
            message.edited = entry.contains_key("edited") || entry.contains_key("edited_unixtime");
            let name = string(entry, "from").unwrap_or("Deleted account");
            let identity = string(entry, "from_id").unwrap_or(name);
            message.from = builder.participant(identity, name, &[], own == Some(identity));
            message.reply_to =
                scalar(entry.get("reply_to_message_id")).and_then(|id| seqs.get(&id).copied());
            for field in ["photo", "file"] {
                if let Some(path) = string(entry, field) {
                    message.kind = CoreChatMessageKind::Media;
                    // A file left out of the export is a sentence in brackets.
                    if !path.starts_with('(') {
                        message.media.push(path.to_string());
                    }
                }
            }
        }
        builder.push(message)?;
        if let Some(id) = scalar(entry.get("id")) {
            seqs.insert(id, seqs.len() as u64 + 1);
        }
    }
    Ok((!builder.is_empty()).then(|| builder.build()))
}

pub fn telegram_parse(json: &str) -> Result<CoreChatImport, CoreError> {
    check_size(json, super::CHAT_IMPORT_MAX_BYTES)?;
    let wrong = || CoreError::malformed("this is not a Telegram export");
    let root: Value =
        serde_json::from_str(json.trim_start_matches('\u{feff}')).map_err(|_| wrong())?;
    let root = root.as_object().ok_or_else(wrong)?;
    let own = root
        .get("personal_information")
        .and_then(|info| scalar(info.get("user_id")))
        .map(|id| format!("user{id}"));
    let listed = root
        .get("chats")
        .and_then(|chats| chats.get("list"))
        .and_then(Value::as_array);
    let objects: Vec<&Map<String, Value>> = match listed {
        Some(list) => list.iter().filter_map(Value::as_object).collect(),
        None if root.contains_key("messages") => vec![root],
        None => return Err(wrong()),
    };
    let mut import = CoreChatImport::default();
    let mut total = 0;
    for object in objects {
        if let Some(chat) = chat(object, own.as_deref(), &mut import.skipped)? {
            total += chat.messages.len();
            if total > super::CHAT_IMPORT_MAX_MESSAGES {
                return Err(CoreError::malformed("the export has too many messages"));
            }
            import.chats.push(chat);
        }
    }
    Ok(import)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_full_export() {
        let json = r#"{"personal_information":{"user_id":7},"chats":{"list":[{"name":"Anna","id":99,"messages":[
            {"id":1,"type":"message","date_unixtime":"0","from":"Anna","from_id":"user1","text":["see ",{"type":"link","text":"https://example.com"}]},
            {"id":2,"type":"message","date_unixtime":"60","from":"Me","from_id":"user7","reply_to_message_id":1,"text":"","photo":"photos/a.jpg"},
            {"id":3,"type":"message","date_unixtime":"61","from":"Me","from_id":"user7","text":"","file":"(File not included. Change data exporting settings to download.)"},
            {"id":4,"type":"service","date_unixtime":"62","actor":"Anna","action":"pin_message","text":""},
            {"id":5}]}]}}"#;
        let import = telegram_parse(json).unwrap();
        assert_eq!(import.skipped, 1);
        let chat = &import.chats[0];
        assert_eq!(chat.key, "99");
        assert!(chat.participants[1].is_self);
        assert_eq!(chat.messages[0].text, "see https://example.com");
        assert_eq!(chat.messages[0].at, "1970-01-01T00:00:00Z");
        assert_eq!(chat.messages[1].reply_to, Some(1));
        assert_eq!(chat.messages[1].media, ["photos/a.jpg"]);
        assert!(chat.messages[2].media.is_empty());
        assert_eq!(chat.messages[3].text, "Anna pin message");
        assert!(telegram_parse("{}").is_err());
    }
}
