//! Instagram's "Download your information" export, in JSON or in HTML. The
//! HTML pages are read by [`instagram_html`](super::instagram_html).
//!
//! Each thread is a folder under `messages/<box>/` holding `message_1.json`,
//! `message_2.json` and so on, newest messages first. Meta writes every UTF-8
//! byte of the JSON's text as its own `\u00XX` escape, which [`unmangle`] undoes.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::instagram_html::{is_html, read_page};
use super::loose::{some, Gather, List, Loose, Object};
use super::{check_size, Builder, CoreChatImport, CoreImportedChat, FORMAT_INSTAGRAM};
use crate::bookmark_file::rfc3339_from_epoch;
use crate::{CoreChatMessage, CoreChatMessageKind, CoreError};

/// Far more than the files Instagram lets one message carry.
pub(super) const MAX_URIS: usize = 1_000;
/// The profile is a few kilobytes, and is read as a whole tree.
const MAX_PROFILE_BYTES: usize = 1024 * 1024;

/// One thread of the export, as the host found it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreInstagramThread {
    /// The thread's folder below `messages/`, such as `inbox/anna_123`. Media
    /// names come back relative to `messages/`.
    pub folder: String,
    /// The text of each `message_N.json` or `message_N.html`, in any order.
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

fn string(value: &Loose) -> Option<String> {
    value
        .text()
        .filter(|text| !text.trim().is_empty())
        .map(unmangle)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct File {
    title: Loose,
    thread_path: Loose,
    participants: List<Members>,
    messages: List<Messages>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Member {
    name: Loose,
}

/// Distinct names in order, as many as a conversation can hold.
#[derive(Default)]
struct Members {
    names: Vec<String>,
    seen: HashSet<String>,
}

impl Members {
    fn add(&mut self, name: String) -> bool {
        if self.seen.insert(name.clone()) {
            self.names.push(name);
        }
        self.names.len() < super::CHAT_IMPORT_MAX_PARTICIPANTS
    }
}

impl Gather for Members {
    type Item = Member;

    fn take(&mut self, member: Option<Member>) -> bool {
        match member.and_then(|member| string(&member.name)) {
            Some(name) => self.add(name),
            None => true,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Attached {
    uri: Loose,
}

#[derive(Default)]
struct Uris(Vec<String>);

impl Gather for Uris {
    type Item = Attached;

    fn take(&mut self, file: Option<Attached>) -> bool {
        if let Some(Loose::Text(uri)) = file.map(|file| file.uri) {
            self.0.push(uri);
        }
        self.0.len() < MAX_URIS
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Share {
    share_text: Loose,
    link: Loose,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    sender_name: Loose,
    timestamp_ms: Loose,
    content: Loose,
    photos: List<Uris>,
    videos: List<Uris>,
    audio_files: List<Uris>,
    gifs: List<Uris>,
    files: List<Uris>,
    sticker: Object<Attached>,
    share: Object<Share>,
    #[serde(deserialize_with = "some")]
    call_duration: Option<Loose>,
    is_unsent: Loose,
}

/// A message before its thread's folder is known: `media` holds the uris as
/// the export wrote them.
pub(super) struct Read {
    pub millis: i64,
    pub sender: Option<String>,
    pub message: CoreChatMessage,
}

/// Newest first, as the file lists them.
#[derive(Default)]
struct Messages {
    read: Vec<Read>,
    skipped: u32,
}

impl Gather for Messages {
    type Item = Entry;

    fn take(&mut self, entry: Option<Entry>) -> bool {
        match entry.and_then(message) {
            Some(read) => self.read.push(read),
            None => self.skipped += 1,
        }
        // One more than the cap, for the caller to see it was passed.
        self.read.len() <= super::CHAT_IMPORT_MAX_MESSAGES
    }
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
    let value = |field: &Map<String, Value>| {
        let value = field.get("value")?.as_str()?;
        (!value.trim().is_empty()).then(|| unmangle(value))
    };
    ["Name", "Username"]
        .iter()
        .find_map(|key| value(fields.get(*key)?.as_object()?))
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

pub(super) fn is_link(uri: &str) -> bool {
    uri.starts_with("https://") || uri.starts_with("http://")
}

pub(super) fn add_line(text: &mut String, line: &str) {
    // Anything longer is cut, so there is no more to add.
    if line.is_empty() || text.len() > super::CHAT_IMPORT_MAX_TEXT_BYTES || text.contains(line) {
        return;
    }
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(line);
}

fn message(entry: Entry) -> Option<Read> {
    let millis: i64 = entry.timestamp_ms.number()?;
    let mut message = CoreChatMessage {
        at: rfc3339_from_epoch(millis.div_euclid(1000))?,
        text: string(&entry.content).unwrap_or_default(),
        ..Default::default()
    };
    let listed = [
        entry.photos,
        entry.videos,
        entry.audio_files,
        entry.gifs,
        entry.files,
    ];
    let mut uris: Vec<String> = listed
        .into_iter()
        .filter_map(|List(uris)| uris)
        .flat_map(|uris| uris.0)
        .collect();
    if let Some(Loose::Text(uri)) = entry.sticker.0.map(|sticker| sticker.uri) {
        uris.push(uri);
    }
    for uri in uris {
        message.kind = CoreChatMessageKind::Media;
        if is_link(&uri) {
            add_line(&mut message.text, &uri);
        } else {
            message.media.push(uri);
        }
    }
    if let Some(share) = entry.share.0 {
        for line in [&share.share_text, &share.link] {
            if let Some(line) = string(line) {
                add_line(&mut message.text, &line);
            }
        }
    }
    if let Some(length) = entry.call_duration {
        message.kind = CoreChatMessageKind::Call;
        if let (true, Some(seconds)) = (message.text.is_empty(), length.number::<u64>()) {
            message.text = format!("Call, {seconds} s");
        }
    }
    if entry.is_unsent == Loose::Bool(true) {
        message.kind = CoreChatMessageKind::Deleted;
    }
    Some(Read {
        millis,
        sender: string(&entry.sender_name),
        message,
    })
}

/// One thread read from its files, before whose account it is is known.
struct Thread<'a> {
    folder: &'a str,
    /// What the export called the folder, which may have been renamed.
    original: Option<String>,
    title: Option<String>,
    members: Members,
    entries: Vec<Read>,
    skipped: u32,
    /// Read from HTML, which names only the people who wrote something.
    html: bool,
}

/// `room` is how many more messages the whole import may hold.
fn read_thread(thread: &CoreInstagramThread, room: usize) -> Result<Thread<'_>, CoreError> {
    let wrong = || CoreError::malformed("this is not an Instagram export");
    let mut whole = Thread {
        folder: thread.folder.trim_matches('/'),
        original: None,
        title: None,
        members: Members::default(),
        entries: Vec::new(),
        skipped: 0,
        html: false,
    };
    let mut pages: Vec<Vec<Read>> = Vec::new();
    let mut held = 0;
    for text in &thread.files {
        if is_html(text) {
            let page = read_page(text)?;
            whole.html = true;
            whole.title = whole.title.or(page.title);
            whole.skipped = whole.skipped.saturating_add(page.skipped);
            held += page.read.len();
            if held > room {
                return Err(super::too_many());
            }
            pages.push(page.read);
            continue;
        }
        let Object(file) =
            serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| wrong())?;
        let file: File = file.ok_or_else(wrong)?;
        let messages = file.messages.0.ok_or_else(wrong)?;
        whole.title = whole.title.or_else(|| string(&file.title));
        whole.original = whole.original.or_else(|| {
            let path = string(&file.thread_path)?;
            let name = path.trim_matches('/').rsplit('/').next()?.to_string();
            (!name.is_empty()).then_some(name)
        });
        for name in file.participants.0.unwrap_or_default().names {
            if !whole.members.add(name) {
                break;
            }
        }
        whole.skipped = whole.skipped.saturating_add(messages.skipped);
        // Newest first in the file, so reversed before the stable sort keeps
        // messages sent in the same millisecond in their order.
        let read: Vec<Read> = messages.read.into_iter().rev().collect();
        held += read.len();
        if held > room {
            return Err(super::too_many());
        }
        pages.push(read);
    }
    // Two pages can meet within one minute, the finest time HTML gives, so the
    // older page goes first.
    pages.sort_by_key(|page| {
        let times = || page.iter().map(|read| read.millis);
        (times().min(), times().max())
    });
    whole.entries = pages.into_iter().flatten().collect();
    for name in whole.entries.iter().filter_map(|read| read.sender.as_ref()) {
        if !whole.html || !whole.members.add(name.clone()) {
            break;
        }
    }
    whole.entries.sort_by_key(|read| read.millis);
    Ok(whole)
}

fn build(thread: Thread<'_>, own: Option<&str>) -> Result<Option<CoreImportedChat>, CoreError> {
    let folder = thread.folder;
    let original = thread.original.as_deref();
    // Its original name, so a thread imported from a renamed folder is still
    // the one a later full export tops up.
    let key = original.unwrap_or_else(|| folder.rsplit('/').next().unwrap_or(folder));
    let members = thread.members.names;
    let title = thread.title.unwrap_or_else(|| {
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
    for Read {
        sender,
        mut message,
        ..
    } in thread.entries
    {
        message.from = sender
            .as_deref()
            .and_then(|name| builder.participant(name, name, &[], Some(name) == own));
        message.media = message
            .media
            .iter()
            .filter_map(|uri| media_name(uri, folder, original))
            .collect();
        builder.push(message)?;
    }
    Ok((!builder.is_empty()).then(|| builder.build()))
}

/// The one name in every thread's participants, which can only be the account
/// holder's when there are at least two threads.
fn common_name(threads: &[Thread<'_>]) -> Option<String> {
    let mut named = threads
        .iter()
        .map(|thread| &thread.members.seen)
        .filter(|names| !names.is_empty());
    let mut common = named.next()?.clone();
    let mut counted = 1;
    for names in named {
        common.retain(|name| names.contains(name));
        counted += 1;
    }
    (counted >= 2 && common.len() == 1).then(|| common.into_iter().next())?
}

/// The one name in more HTML threads than any other. A thread the holder never
/// answered does not name them, so [`common_name`] would find nobody.
fn most_common_name(threads: &[Thread<'_>]) -> Option<String> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for name in threads
        .iter()
        .filter(|thread| thread.html)
        .flat_map(|thread| &thread.members.seen)
    {
        *counts.entry(name).or_default() += 1;
    }
    let most = counts.values().copied().max().filter(|most| *most >= 2)?;
    let mut named = counts.into_iter().filter(|(_, count)| *count == most);
    let (name, _) = named.next()?;
    named.next().is_none().then(|| name.to_string())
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
        check_size(profile, MAX_PROFILE_BYTES)?;
    }
    let mut room = super::CHAT_IMPORT_MAX_MESSAGES;
    let mut read = Vec::new();
    for thread in threads {
        let thread = read_thread(thread, room)?;
        room -= thread.entries.len();
        read.push(thread);
    }
    let own = profile
        .and_then(profile_name)
        .or_else(|| common_name(&read))
        .or_else(|| most_common_name(&read));
    let mut import = CoreChatImport::default();
    let mut keys: HashMap<String, usize> = HashMap::new();
    for thread in read {
        import.skipped = import.skipped.saturating_add(thread.skipped);
        let folder = thread.folder;
        let Some(mut chat) = build(thread, own.as_deref())? else {
            continue;
        };
        // The same thread can sit in two boxes; each is its own conversation.
        let seen = keys.entry(chat.key.clone()).or_default();
        *seen += 1;
        if *seen > 1 {
            chat.key = folder.to_string();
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

    #[test]
    fn a_flood_of_names_and_files_is_held_to_a_limit() {
        let names: Vec<String> = (0..5_000)
            .map(|n| format!(r#"{{"name":"n{n}"}}"#))
            .collect();
        let uris: Vec<String> = (0..5_000)
            .map(|n| format!(r#"{{"uri":"messages/inbox/a/photos/{n}.jpg"}}"#))
            .collect();
        let json = format!(
            r#"{{"participants":[{}],"messages":[{{"timestamp_ms":1,"photos":[{}]}}]}}"#,
            names.join(","),
            uris.join(",")
        );
        let import = instagram_parse(&[thread("inbox/a", &[&json])], None).unwrap();
        let chat = &import.chats[0];
        assert_eq!(
            chat.participants.len(),
            super::super::CHAT_IMPORT_MAX_PARTICIPANTS
        );
        assert_eq!(chat.messages[0].media.len(), MAX_URIS);
    }
}
