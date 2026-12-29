//! Telegram Desktop's `result.json`, for one chat or a whole account.

use std::collections::HashMap;

use serde::Deserialize;

use super::loose::{present, Gather, List, Loose, Object};
use super::{check_size, Builder, CoreChatImport, FORMAT_TELEGRAM};
use crate::bookmark_file::rfc3339_from_epoch;
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Root {
    personal_information: Object<Person>,
    chats: Object<Chats>,
    name: Loose,
    id: Loose,
    #[serde(deserialize_with = "messages")]
    messages: Option<List<Messages>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Person {
    user_id: Loose,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Chats {
    list: List<AllChats>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Chat {
    name: Loose,
    id: Loose,
    messages: List<Messages>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    id: Loose,
    #[serde(rename = "type")]
    kind: Loose,
    date: Loose,
    date_unixtime: Loose,
    actor: Loose,
    action: Loose,
    text: Loose,
    #[serde(deserialize_with = "present")]
    edited: bool,
    #[serde(deserialize_with = "present")]
    edited_unixtime: bool,
    from: Loose,
    from_id: Loose,
    reply_to_message_id: Loose,
    /// There when the message replied to is in another chat, whose ids are its own.
    #[serde(deserialize_with = "present")]
    reply_to_peer_id: bool,
    photo: Loose,
    file: Loose,
}

/// A lone chat is told from an account by having `messages` at all.
fn messages<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<List<Messages>>, D::Error> {
    List::deserialize(deserializer).map(Some)
}

struct Messages {
    builder: Builder,
    seqs: HashMap<String, u64>,
    skipped: u32,
    error: Option<CoreError>,
}

impl Default for Messages {
    fn default() -> Self {
        Self {
            builder: Builder::new(FORMAT_TELEGRAM, "", ""),
            seqs: HashMap::new(),
            skipped: 0,
            error: None,
        }
    }
}

fn plain(value: &Loose) -> &str {
    match value {
        Loose::Text(text) | Loose::Runs(text) => text,
        _ => "",
    }
}

fn time(entry: &Entry) -> Option<String> {
    entry
        .date_unixtime
        .scalar()
        .and_then(|seconds| seconds.parse().ok())
        .and_then(rfc3339_from_epoch)
        .or_else(|| entry.date.text().map(ToOwned::to_owned))
}

impl Gather for Messages {
    type Item = Entry;

    fn take(&mut self, entry: Option<Entry>) -> bool {
        let Some((entry, at)) = entry.and_then(|entry| time(&entry).map(|at| (entry, at))) else {
            self.skipped += 1;
            return true;
        };
        let mut message = CoreChatMessage {
            at,
            ..Default::default()
        };
        if entry.kind.text() == Some("service") {
            message.kind = if entry.action.text() == Some("phone_call") {
                CoreChatMessageKind::Call
            } else {
                CoreChatMessageKind::System
            };
            let action = entry.action.text().unwrap_or_default().replace('_', " ");
            let words = [
                entry.actor.text().unwrap_or_default(),
                &action,
                plain(&entry.text),
            ];
            message.text = words
                .into_iter()
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
        } else {
            message.text = plain(&entry.text).to_string();
            message.edited = entry.edited || entry.edited_unixtime;
            let name = entry.from.text().unwrap_or("Deleted account");
            let identity = entry.from_id.text().unwrap_or(name);
            message.from = self.builder.participant(identity, name, &[], false);
            message.reply_to = entry
                .reply_to_message_id
                .scalar()
                .filter(|_| !entry.reply_to_peer_id)
                .and_then(|id| self.seqs.get(id).copied());
            for path in [&entry.photo, &entry.file] {
                if let Some(path) = path.text() {
                    message.kind = CoreChatMessageKind::Media;
                    // A file left out of the export is a sentence in brackets.
                    if !path.starts_with('(') {
                        message.media.push(path.to_string());
                    }
                }
            }
        }
        if let Err(error) = self.builder.push(message) {
            self.error = Some(error);
            return false;
        }
        if let Some(id) = entry.id.scalar() {
            let seq = self.builder.len() as u64;
            self.seqs.insert(id.to_string(), seq);
        }
        true
    }
}

#[derive(Default)]
struct AllChats {
    chats: Vec<Builder>,
    messages: usize,
    skipped: u32,
    error: Option<CoreError>,
}

impl Gather for AllChats {
    type Item = Chat;

    fn take(&mut self, chat: Option<Chat>) -> bool {
        let Some(Chat {
            name,
            id,
            messages: List(Some(read)),
        }) = chat
        else {
            return true;
        };
        self.skipped = self.skipped.saturating_add(read.skipped);
        self.error = read.error;
        if !read.builder.is_empty() {
            let mut chat = read.builder;
            chat.name(
                id.scalar()
                    .unwrap_or_else(|| name.text().unwrap_or(UNNAMED)),
                name.text().unwrap_or(UNNAMED),
            );
            self.messages += chat.len();
            if self.messages > super::CHAT_IMPORT_MAX_MESSAGES {
                self.error = Some(super::too_many());
            }
            self.chats.push(chat);
        }
        self.error.is_none()
    }
}

const UNNAMED: &str = "Saved messages";

pub fn telegram_parse(json: &str) -> Result<CoreChatImport, CoreError> {
    check_size(json, super::CHAT_IMPORT_MAX_BYTES)?;
    let wrong = || CoreError::malformed("this is not a Telegram export");
    let Object(root) =
        serde_json::from_str(json.trim_start_matches('\u{feff}')).map_err(|_| wrong())?;
    let root: Root = root.ok_or_else(wrong)?;
    let own = root
        .personal_information
        .0
        .and_then(|person| person.user_id.scalar().map(|id| format!("user{id}")));
    let read = match (root.chats.0.and_then(|chats| chats.list.0), root.messages) {
        (Some(all), _) => all,
        (None, Some(messages)) => {
            let mut one = AllChats::default();
            one.take(Some(Chat {
                name: root.name,
                id: root.id,
                messages,
            }));
            one
        }
        (None, None) => return Err(wrong()),
    };
    if let Some(error) = read.error {
        return Err(error);
    }
    // The account is named before or after its chats, so this waits for both.
    let finish = |mut chat: Builder| {
        if let Some(own) = &own {
            chat.mark_self(own);
        }
        chat.build()
    };
    Ok(CoreChatImport {
        chats: read.chats.into_iter().map(finish).collect(),
        skipped: read.skipped,
        ..Default::default()
    })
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

    #[test]
    fn a_reply_names_the_message_it_answers() {
        let json = r#"{"name":"Anna","id":99,"messages":[
            {"type":"message","date_unixtime":"0","from":"Anna","from_id":"user1","text":"no id"},
            {"id":8,"type":"message","date_unixtime":"60","from":"Anna","from_id":"user1","text":"lunch?"},
            {"id":9,"type":"message","date_unixtime":"61","from":"Bo","from_id":"user2","text":"yes","reply_to_message_id":8},
            {"id":10,"type":"message","date_unixtime":"62","from":"Bo","from_id":"user2","text":"elsewhere","reply_to_message_id":8,"reply_to_peer_id":"channel5"}]}"#;
        let messages = &telegram_parse(json).unwrap().chats[0].messages;
        assert_eq!(messages[2].reply_to, Some(messages[1].seq));
        assert_eq!(messages[3].reply_to, None);
    }

    #[test]
    fn fields_in_any_order_and_of_the_wrong_kind_are_read_past() {
        let json = r#"{"chats":{"list":[5,{"messages":[7,[1],{"id":1,"date":"2024-01-01T00:00:00",
            "from":"Sam","from_id":"user7","text":{"text":"no"},"photo":3,"edited":null,"extra":[[{}]]}],
            "name":"Anna","id":99}]},"personal_information":{"user_id":7}}"#;
        let import = telegram_parse(json).unwrap();
        assert_eq!(import.skipped, 2);
        let chat = &import.chats[0];
        assert_eq!((chat.key.as_str(), chat.title.as_str()), ("99", "Anna"));
        assert!(chat.participants[0].is_self);
        assert!(chat.messages[0].edited && chat.messages[0].text.is_empty());
    }

    #[test]
    fn too_many_messages_across_chats_are_refused() {
        let half = super::super::CHAT_IMPORT_MAX_MESSAGES / 2 + 1;
        let messages = vec![r#"{"date":"1"}"#; half].join(",");
        let chat = format!(r#"{{"messages":[{messages}]}}"#);
        let json = format!(r#"{{"chats":{{"list":[{chat},{chat}]}}}}"#);
        let error = telegram_parse(&json).unwrap_err().to_string();
        assert!(error.contains("too many messages"), "{error}");
    }
}
