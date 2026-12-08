//! Instagram's "Download your information" export, in JSON.
//!
//! Each thread is a folder under `messages/<box>/` holding `message_1.json`,
//! `message_2.json` and so on, newest messages first. Meta writes every UTF-8
//! byte of the text as its own `\u00XX` escape, which [`unmangle`] undoes.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{check_size, Builder, CoreChatImport, CoreImportedChat, FORMAT_INSTAGRAM};
use crate::bookmark_file::rfc3339_from_epoch;
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

const MEDIA_FIELDS: [&str; 5] = ["photos", "videos", "audio_files", "gifs", "files"];

/// One thread of the export, as the host found it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreInstagramThread {
    /// The thread's folder below `messages/`, such as `inbox/anna_123`. Media
    /// names come back relative to `messages/`.
    pub folder: String,
    /// The text of each `message_N.json`, in any order.
    pub files: Vec<String>,
}

/// Text Meta wrote as one character per UTF-8 byte, read back as UTF-8.
/// Anything that does not decode was not written that way and is kept.
fn unmangle(text: &str) -> String {
    if text.is_ascii() || text.chars().any(|c| c as u32 > 0xff) {
        return text.to_string();
    }
    let bytes: Vec<u8> = text.chars().map(|c| c as u8).collect();
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_string())
}

fn string(object: &Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(unmangle)
}

/// The account holder's name from `personal_information.json`.
fn profile_name(json: &str) -> Option<String> {
    let root: Value = serde_json::from_str(json.trim_start_matches('\u{feff}')).ok()?;
    let fields = root
        .get("profile_user")?
        .as_array()?
        .first()?
        .get("string_map_data")?
        .as_object()?;
    ["Name", "Username"].iter().find_map(|key| {
        fields
            .get(*key)?
            .as_object()
            .and_then(|field| string(field, "value"))
    })
}

/// A file's name relative to `messages/`. The export writes it from the top
/// of the download, and that top changed between versions, so only what
/// follows the thread's folder is kept: found by `original`, the name the
/// export gave that folder, by the name it has now, or by its place below
/// `messages/<box>/`.
fn media_name(uri: &str, folder: &str, original: Option<&str>) -> Option<String> {
    let current = folder.rsplit('/').next().filter(|name| !name.is_empty());
    let named = [original, current]
        .into_iter()
        .flatten()
        .find_map(|thread| uri.split_once(&format!("{thread}/")).map(|(_, rest)| rest));
    let rest = named.or_else(|| {
        let (_, below) = uri.split_once("messages/")?;
        below.splitn(3, '/').nth(2)
    })?;
    (!rest.is_empty()).then(|| format!("{folder}/{rest}"))
}

fn is_link(uri: &str) -> bool {
    uri.starts_with("https://") || uri.starts_with("http://")
}

fn add_line(text: &mut String, line: &str) {
    if line.is_empty() || text.contains(line) {
        return;
    }
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(line);
}

fn message(
    entry: &Map<String, Value>,
    folder: &str,
    original: Option<&str>,
) -> Option<(i64, CoreChatMessage)> {
    let millis = entry.get("timestamp_ms")?.as_i64()?;
    let at = rfc3339_from_epoch(millis.div_euclid(1000))?;
    let mut message = CoreChatMessage {
        at,
        text: string(entry, "content").unwrap_or_default(),
        ..Default::default()
    };
    let mut uris: Vec<&str> = MEDIA_FIELDS
        .iter()
        .filter_map(|field| entry.get(*field)?.as_array())
        .flatten()
        .filter_map(|item| item.get("uri")?.as_str())
        .collect();
    uris.extend(entry.get("sticker").and_then(|s| s.get("uri")?.as_str()));
    for uri in uris {
        if is_link(uri) {
            add_line(&mut message.text, uri);
        } else if let Some(name) = media_name(uri, folder, original) {
            message.media.push(name);
        }
        message.kind = CoreChatMessageKind::Media;
    }
    if let Some(share) = entry.get("share").and_then(Value::as_object) {
        for key in ["share_text", "link"] {
            if let Some(line) = string(share, key) {
                add_line(&mut message.text, &line);
            }
        }
    }
    if entry.contains_key("call_duration") {
        message.kind = CoreChatMessageKind::Call;
        let seconds = entry.get("call_duration").and_then(Value::as_u64);
        if let (true, Some(seconds)) = (message.text.is_empty(), seconds) {
            message.text = format!("Call, {seconds} s");
        }
    }
    if entry.get("is_unsent").and_then(Value::as_bool) == Some(true) {
        message.kind = CoreChatMessageKind::Deleted;
    }
    Some((millis, message))
}

fn thread(
    thread: &CoreInstagramThread,
    own: Option<&str>,
    skipped: &mut u32,
) -> Result<Option<CoreImportedChat>, CoreError> {
    let wrong = || CoreError::malformed("this is not an Instagram export");
    let folder = thread.folder.trim_matches('/');
    let mut original: Option<String> = None;
    let mut title = None;
    let mut members: Vec<String> = Vec::new();
    let mut entries: Vec<(i64, Option<String>, CoreChatMessage)> = Vec::new();
    for file in &thread.files {
        let root: Value =
            serde_json::from_str(file.trim_start_matches('\u{feff}')).map_err(|_| wrong())?;
        let root = root.as_object().ok_or_else(wrong)?;
        let listed = root.get("messages").and_then(Value::as_array);
        let listed = listed.ok_or_else(wrong)?;
        title = title.or_else(|| string(root, "title"));
        // The folder may have been renamed; the export still says what it was.
        original = original.or_else(|| {
            let path = string(root, "thread_path")?;
            let name = path.trim_matches('/').rsplit('/').next()?.to_string();
            (!name.is_empty()).then_some(name)
        });
        for person in root
            .get("participants")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = person.as_object().and_then(|p| string(p, "name")) {
                if !members.contains(&name) {
                    members.push(name);
                }
            }
        }
        // Newest first in the file, so reversed before the stable sort keeps
        // messages sent in the same millisecond in their order.
        for entry in listed.iter().rev() {
            let read = entry
                .as_object()
                .and_then(|e| Some((e, message(e, folder, original.as_deref())?)));
            let Some((entry, (millis, message))) = read else {
                *skipped += 1;
                continue;
            };
            entries.push((millis, string(entry, "sender_name"), message));
        }
    }
    entries.sort_by_key(|(millis, _, _)| *millis);
    // Its original name, so a thread imported from a renamed folder is still
    // the one a later full export tops up.
    let key = original
        .as_deref()
        .unwrap_or_else(|| folder.rsplit('/').next().unwrap_or(folder));

    let title = title.unwrap_or_else(|| {
        let others: Vec<&str> = members
            .iter()
            .map(String::as_str)
            .filter(|name| Some(*name) != own)
            .collect();
        if others.is_empty() {
            key.to_string()
        } else {
            others.join(", ")
        }
    });
    let mut builder = Builder::new(FORMAT_INSTAGRAM, key, &title);
    for name in &members {
        builder.participant(name, name, &[], Some(name.as_str()) == own);
    }
    for (_, sender, mut message) in entries {
        message.from = sender
            .as_deref()
            .and_then(|name| builder.participant(name, name, &[], Some(name) == own));
        builder.push(message)?;
    }
    Ok((!builder.is_empty()).then(|| builder.build()))
}

/// The one name in every thread's participants, which can only be the account
/// holder's when there are at least two threads.
fn common_name(threads: &[CoreInstagramThread]) -> Option<String> {
    let mut common: Option<HashSet<String>> = None;
    let mut counted = 0;
    for thread in threads {
        let mut names = HashSet::new();
        for file in &thread.files {
            let Ok(Value::Object(root)) = serde_json::from_str(file.trim_start_matches('\u{feff}'))
            else {
                continue;
            };
            for person in root
                .get("participants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                names.extend(person.as_object().and_then(|p| string(p, "name")));
            }
        }
        if names.is_empty() {
            continue;
        }
        counted += 1;
        common = Some(match common {
            Some(before) => before.intersection(&names).cloned().collect(),
            None => names,
        });
    }
    let common = common?;
    (counted >= 2 && common.len() == 1).then(|| common.into_iter().next())?
}

/// Reads the threads of an Instagram export. `profile` is the export's
/// `personal_information.json`, which says whose account it is.
pub fn instagram_parse(
    threads: &[CoreInstagramThread],
    profile: Option<&str>,
) -> Result<CoreChatImport, CoreError> {
    let total: usize = threads
        .iter()
        .flat_map(|thread| &thread.files)
        .map(String::len)
        .sum();
    if total > super::CHAT_IMPORT_MAX_BYTES {
        return Err(CoreError::malformed("the export is too large"));
    }
    if let Some(profile) = profile {
        check_size(profile, super::CHAT_IMPORT_MAX_BYTES)?;
    }
    let own = profile
        .and_then(profile_name)
        .or_else(|| common_name(threads));
    let mut import = CoreChatImport::default();
    let mut count = 0;
    let mut keys: HashMap<String, usize> = HashMap::new();
    for each in threads {
        let Some(mut chat) = thread(each, own.as_deref(), &mut import.skipped)? else {
            continue;
        };
        count += chat.messages.len();
        if count > super::CHAT_IMPORT_MAX_MESSAGES {
            return Err(CoreError::malformed("the export has too many messages"));
        }
        // The same thread can sit in two boxes; each is its own conversation.
        let seen = keys.entry(chat.key.clone()).or_default();
        *seen += 1;
        if *seen > 1 {
            chat.key = each.folder.trim_matches('/').to_string();
        }
        import.chats.push(chat);
    }
    Ok(import)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thread(folder: &str, files: &[&str]) -> CoreInstagramThread {
        CoreInstagramThread {
            folder: folder.into(),
            files: files.iter().map(|f| f.to_string()).collect(),
        }
    }

    const NEWER: &str = r#"{"participants":[{"name":"Anna"},{"name":"Sam"}],"title":"Anna","thread_path":"inbox/anna_123","messages":[
        {"sender_name":"Sam","timestamp_ms":4000,"content":"CafÃ© ð\u009f\u0098\u0080"},
        {"sender_name":"Anna","timestamp_ms":3000,"photos":[{"uri":"your_instagram_activity/messages/inbox/anna_123/photos/a.jpg"}],"content":"Anna sent an attachment."},
        {"sender_name":"Anna","timestamp_ms":3000,"content":"first in the same millisecond"}
    ]}"#;
    const OLDER: &str = r#"{"participants":[{"name":"Anna"},{"name":"Sam"}],"title":"Anna","messages":[
        {"sender_name":"Sam","timestamp_ms":2000,"share":{"link":"https://example.com/p/1","share_text":"look"}},
        {"sender_name":"Anna","timestamp_ms":1500,"call_duration":42},
        {"sender_name":"Sam","timestamp_ms":1200,"gifs":[{"uri":"https://media.example/g.gif"}]},
        {"sender_name":"Anna","timestamp_ms":1000,"content":"hi","is_unsent":true},
        {"sender_name":"Anna"}
    ]}"#;

    #[test]
    fn reads_a_thread_split_across_files() {
        let profile = r#"{"profile_user":[{"string_map_data":{"Name":{"value":"Sam"}}}]}"#;
        let import =
            instagram_parse(&[thread("inbox/anna_123", &[NEWER, OLDER])], Some(profile)).unwrap();
        assert_eq!(import.skipped, 1);
        let chat = &import.chats[0];
        assert_eq!(
            (chat.key.as_str(), chat.title.as_str()),
            ("anna_123", "Anna")
        );
        assert_eq!(chat.format, FORMAT_INSTAGRAM);
        assert!(chat.participants[1].is_self);
        let texts: Vec<&str> = chat.messages.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "hi",
                "https://media.example/g.gif",
                "Call, 42 s",
                "look\nhttps://example.com/p/1",
                "first in the same millisecond",
                "Anna sent an attachment.",
                "Caf\u{e9} \u{1f600}",
            ]
        );
        let kinds: Vec<_> = chat.messages.iter().map(|m| m.kind).collect();
        assert_eq!(kinds[0], CoreChatMessageKind::Deleted);
        assert_eq!(kinds[1], CoreChatMessageKind::Media);
        assert_eq!(kinds[2], CoreChatMessageKind::Call);
        assert!(chat.messages[1].media.is_empty());
        assert_eq!(chat.messages[5].media, ["inbox/anna_123/photos/a.jpg"]);
        assert_eq!(chat.messages[0].at, "1970-01-01T00:00:01Z");
        assert_eq!(chat.messages[6].from.as_deref(), Some("p2"));
        assert_eq!(chat.messages.last().unwrap().seq, 7);
    }

    #[test]
    fn the_holder_is_the_name_in_every_thread() {
        let other = r#"{"participants":[{"name":"Bo"},{"name":"Sam"}],"messages":[
            {"sender_name":"Bo","timestamp_ms":1,"content":"yo"}]}"#;
        let import = instagram_parse(
            &[
                thread("inbox/anna_123", &[NEWER]),
                thread("message_requests/bo_9", &[other]),
            ],
            None,
        )
        .unwrap();
        let bo = &import.chats[1];
        assert_eq!(bo.title, "Bo");
        assert!(bo.participants.iter().any(|p| p.name == "Sam" && p.is_self));
        assert!(!import.chats[0].participants[0].is_self);
    }

    #[test]
    fn a_renamed_thread_folder_still_finds_its_media() {
        let import = instagram_parse(&[thread("Chats/Anna and me", &[NEWER])], None).unwrap();
        let chat = &import.chats[0];
        assert_eq!(chat.key, "anna_123");
        assert_eq!(chat.messages[1].media, ["Chats/Anna and me/photos/a.jpg"]);
        assert_eq!(
            media_name(
                "your_instagram_activity/messages/inbox/old_name/videos/v.mp4",
                "Chats/new name",
                None
            ),
            Some("Chats/new name/videos/v.mp4".into())
        );
    }

    #[test]
    fn plain_text_and_strangers_are_left_alone() {
        assert_eq!(unmangle("caf\u{e9}"), "caf\u{e9}");
        assert_eq!(unmangle("\u{e9}\u{1f600}"), "\u{e9}\u{1f600}");
        assert_eq!(media_name("photos/a.jpg", "inbox/anna_123", None), None);
        assert_eq!(
            media_name(
                "messages/inbox/anna_123/photos/a.jpg",
                "inbox/anna_123",
                None
            ),
            Some("inbox/anna_123/photos/a.jpg".into())
        );
        assert!(instagram_parse(&[thread("inbox/x", &["{}"])], None).is_err());
        assert!(instagram_parse(&[thread("inbox/x", &["[]"])], None).is_err());
    }
}
