//! The imported chat archive: conversation and part payloads, the transcript
//! they point at, and the read-only media tree Drive shows.
//!
//! A conversation is small and editable. Its messages are not stored in
//! payloads: each part names one transcript blob and the media blobs its
//! messages refer to, so an archive of any size costs a handful of objects. A
//! part changes only when messages are deleted from it, which edits the stored
//! payload in place: it has no draft built from a parse, since nothing may
//! rewrite its media list from a lenient read.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::notes::{attachment_json, parse_attachment, CoreNoteAttachment};
use crate::payload::{
    as_object, declared_readable, entry_with, extra_of, refuse_newer_major, stamp, trimmed,
    upgraded, write_payload,
};
use crate::{CoreError, CorePayloadKind};
use sealbook_protocol::PAYLOAD_SCHEMA_VERSION;

pub use sealbook_protocol::DEFAULT_CHAT_COLLECTION_NAME;
pub use sealbook_protocol::{
    CHAT_COLLECTION_CONTENT_TYPE, CHAT_CONVERSATION_CONTENT_TYPE, CHAT_PART_CONTENT_TYPE,
};

pub const UNTITLED_CONVERSATION_TITLE: &str = "Untitled conversation";
pub const UNTITLED_CHAT_COLLECTION_NAME: &str = "Untitled collection";
/// The apps a thread can be marked as coming from, as stored key and label.
pub const CHAT_PLATFORMS: &[(&str, &str)] = &[
    ("whatsapp", "WhatsApp"),
    ("signal", "Signal"),
    ("telegram", "Telegram"),
    ("sms", "SMS"),
    ("imessage", "iMessage"),
    ("messenger", "Messenger"),
    ("instagram", "Instagram"),
    ("discord", "Discord"),
    ("slack", "Slack"),
    ("email", "Email"),
];
pub const CHAT_PLATFORM_MAX_CHARS: usize = 40;

/// What to store for a platform the person picked or typed. A known app's name
/// becomes its key, so typing "signal" and picking Signal are the same thing.
pub fn chat_platform_value(typed: &str) -> Option<String> {
    let spaced = typed.split_whitespace().collect::<Vec<_>>().join(" ");
    let name: String = spaced
        .chars()
        .filter(|c| !c.is_control())
        .take(CHAT_PLATFORM_MAX_CHARS)
        .collect();
    let name = name.trim_end();
    let known = CHAT_PLATFORMS
        .iter()
        .find(|(key, label)| key.eq_ignore_ascii_case(name) || label.eq_ignore_ascii_case(name));
    match known {
        Some((key, _)) => Some(key.to_string()),
        None => (!name.is_empty()).then(|| name.to_string()),
    }
}
/// The virtual folder Drive shows chat media under.
pub const CHAT_MEDIA_FOLDER_NAME: &str = "Messages";

/// A part closes at whichever of these it reaches first, which keeps its
/// payload under the 256 KiB padding bucket and its transcript in one chunk.
pub const CHAT_PART_MAX_MESSAGES: u32 = 5_000;
pub const CHAT_PART_MAX_TRANSCRIPT_BYTES: u32 = 4 * 1024 * 1024;
pub const CHAT_PART_MAX_MEDIA: u32 = 400;
pub const CHAT_PREVIEW_CHARS: usize = 120;

const TRANSCRIPT_VERSION: u64 = 1;

pub const CHAT_CONVERSATION_KEYS: &[&str] = &[
    "@type",
    "version",
    "title",
    "color",
    "source",
    "timeZone",
    "platform",
    "collectionId",
    "mergedInto",
    "participants",
    "messageCount",
    "mediaCount",
    "firstAt",
    "lastAt",
    "lastPreview",
    "createdAt",
    "updatedAt",
];

pub const CHAT_COLLECTION_KEYS: &[&str] = &[
    "@type",
    "version",
    "name",
    "parentId",
    "color",
    "archived",
    "createdAt",
    "updatedAt",
];

pub const CHAT_PART_KEYS: &[&str] = &[
    "@type",
    "version",
    "conversationId",
    "index",
    "firstAt",
    "lastAt",
    "messageCount",
    "transcript",
    "media",
    "createdAt",
    "updatedAt",
];

const PARTICIPANT_KEYS: &[&str] = &[
    "id",
    "name",
    "alias",
    "addresses",
    "contactId",
    "isSelf",
    "sameAs",
];

/// Where a conversation was imported from. `key` is the thread's identity in
/// that app, which is how a later import of the same thread is recognised.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatSource {
    pub format: String,
    pub key: String,
    #[serde(default)]
    pub imported_at: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatParticipant {
    /// Unique within the conversation; a message's `from` names it.
    pub id: String,
    /// As the export gave it, which is how a later import finds them again.
    pub name: String,
    /// What the person calls them instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Phone numbers, email addresses and handles as the export gave them.
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_id: Option<String>,
    #[serde(default)]
    pub is_self: bool,
    /// Who this is in a conversation merged with this one, as
    /// `conversation/participant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub same_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<String>,
}

impl CoreChatParticipant {
    pub fn shown_name(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
}

/// A folder of conversations. Collections nest.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatCollectionDraft {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Put away with everything under it, out of the conversation list.
    #[serde(default)]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatCollection {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<String>,
    pub readable: bool,
    pub raw: String,
}

impl CoreChatCollection {
    pub fn draft(&self) -> CoreChatCollectionDraft {
        CoreChatCollectionDraft {
            name: self.name.clone(),
            parent_id: self.parent_id.clone(),
            color: self.color.clone(),
            archived: self.archived,
            raw: Some(self.raw.clone()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatConversationDraft {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default)]
    pub source: CoreChatSource,
    /// The zone that message times without an offset are in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// A [`CHAT_PLATFORMS`] key or a name the person typed, when they said which
    /// app it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// The collection it is filed in.
    #[serde(default)]
    pub collection_id: String,
    /// The conversation this one is shown as part of: see `crate::chat_thread`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub merged_into: Option<String>,
    #[serde(default)]
    pub participants: Vec<CoreChatParticipant>,
    #[serde(default)]
    pub message_count: u32,
    #[serde(default)]
    pub media_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatConversation {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub source: CoreChatSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default)]
    pub collection_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub merged_into: Option<String>,
    pub participants: Vec<CoreChatParticipant>,
    pub message_count: u32,
    pub media_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// When it went into the trash: see `crate::trash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<String>,
    /// False when the payload declares a schema major this build does not write.
    pub readable: bool,
    pub raw: String,
}

impl CoreChatConversation {
    /// The app the thread is from: what the person said, else what the import
    /// format implies. A CSV file implies nothing.
    pub fn platform_key(&self) -> Option<&str> {
        self.platform
            .as_deref()
            .or(match self.source.format.as_str() {
                "whatsapp" => Some("whatsapp"),
                "telegram" => Some("telegram"),
                "instagram" => Some("instagram"),
                "sms-backup" => Some("sms"),
                _ => None,
            })
    }

    pub fn draft(&self) -> CoreChatConversationDraft {
        CoreChatConversationDraft {
            title: self.title.clone(),
            color: self.color.clone(),
            source: self.source.clone(),
            time_zone: self.time_zone.clone(),
            platform: self.platform.clone(),
            collection_id: self.collection_id.clone(),
            merged_into: self.merged_into.clone(),
            participants: self.participants.clone(),
            message_count: self.message_count,
            media_count: self.media_count,
            first_at: self.first_at.clone(),
            last_at: self.last_at.clone(),
            last_preview: self.last_preview.clone(),
            raw: Some(self.raw.clone()),
        }
    }
}

/// One media file a part's messages refer to, with its thumbnail blob.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMedia {
    pub file: CoreNoteAttachment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<CoreNoteAttachment>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatPartDraft {
    pub conversation_id: String,
    pub index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<String>,
    pub message_count: u32,
    pub transcript: CoreNoteAttachment,
    #[serde(default)]
    pub media: Vec<CoreChatMedia>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatPart {
    pub id: String,
    pub conversation_id: String,
    pub index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<String>,
    pub message_count: u32,
    /// `None` when the stored entry cannot name its bytes in full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript: Option<CoreNoteAttachment>,
    pub media: Vec<CoreChatMedia>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<String>,
    pub readable: bool,
    pub raw: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum CoreChatMessageKind {
    #[default]
    Text,
    Media,
    System,
    Call,
    Deleted,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMessage {
    /// Unique within the conversation and increasing.
    pub seq: u64,
    /// RFC 3339 when the source gave an offset, otherwise a local time in the
    /// conversation's zone.
    pub at: String,
    /// A participant id. Absent on a system message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, deserialize_with = "lenient_kind")]
    pub kind: CoreChatMessageKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    /// Attachment ids, each in the media list of the same part.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edited: bool,
    /// The `seq` of an archived message this is a fuller or later version of.
    /// A later import adds parts, so it cannot change the original.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<u64>,
    /// The person deleted it here. What is left says only when it was sent and
    /// by whom, so that importing the chat again does not bring it back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "uniffi", uniffi(default = false))]
    pub removed: bool,
}

impl CoreChatMessage {
    /// What stays in the transcript once the person deletes this message. A
    /// build that does not know `removed` shows it as a deleted message.
    pub fn removed(&self) -> CoreChatMessage {
        CoreChatMessage {
            seq: self.seq,
            at: self.at.clone(),
            from: self.from.clone(),
            kind: CoreChatMessageKind::Deleted,
            replaces: self.replaces,
            removed: true,
            ..Default::default()
        }
    }
}

/// The messages as a thread shows them: superseded versions dropped, in time
/// order, and a newer version where the one it replaced was.
pub fn chat_thread_order(messages: Vec<CoreChatMessage>) -> Vec<CoreChatMessage> {
    let replaced: HashMap<u64, u64> = messages
        .iter()
        .filter_map(|m| Some((m.seq, m.replaces?)))
        .collect();
    let gone: HashSet<u64> = replaced.values().copied().collect();
    // A version only ever replaces an earlier one, which also ends any loop a
    // damaged transcript could make.
    let place = |mut seq: u64| {
        while let Some(&earlier) = replaced.get(&seq).filter(|&&earlier| earlier < seq) {
            seq = earlier;
        }
        seq
    };
    let mut shown: Vec<(u64, CoreChatMessage)> = messages
        .into_iter()
        .filter(|m| !gone.contains(&m.seq))
        .map(|mut m| {
            let at = place(m.seq);
            m.replaces = None;
            (at, m)
        })
        .collect();
    shown.sort_by(|(a_seq, a), (b_seq, b)| a.at.cmp(&b.at).then(a_seq.cmp(b_seq)));
    shown.into_iter().map(|(_, m)| m).collect()
}

/// Where the run of parts holding `from` begins, with `parts` ordered by their
/// first message. Parts whose times overlap, as a later import of older history
/// makes them, have to be read together to be put in order.
pub fn chat_part_page_start(parts: &[&CoreChatPart], from: usize) -> usize {
    let mut start = 0;
    let mut reached: Option<&str> = None;
    for (index, part) in parts.iter().enumerate().take(from.saturating_add(1)) {
        if reached.is_none_or(|end| part.first_at.as_deref().is_some_and(|first| first > end)) {
            start = index;
        }
        reached = reached.max(part.last_at.as_deref());
    }
    start
}

/// A kind a later build adds still shows its text.
fn lenient_kind<'de, D>(deserializer: D) -> Result<CoreChatMessageKind, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn count(object: &Map<String, Value>, key: &str) -> u32 {
    object
        .get(key)
        .and_then(Value::as_u64)
        .map_or(0, |count| u32::try_from(count).unwrap_or(u32::MAX))
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_participant(value: &Value) -> Option<CoreChatParticipant> {
    let object = value.as_object()?;
    let id = trimmed(object, "id")?;
    Some(CoreChatParticipant {
        name: trimmed(object, "name").unwrap_or_else(|| id.clone()),
        alias: trimmed(object, "alias"),
        addresses: strings(object.get("addresses")),
        contact_id: trimmed(object, "contactId"),
        is_self: object.get("isSelf") == Some(&Value::Bool(true)),
        same_as: trimmed(object, "sameAs"),
        extra: extra_of(object, PARTICIPANT_KEYS),
        id,
    })
}

fn participant_json(participant: &CoreChatParticipant) -> Value {
    let mut entry = entry_with(&participant.extra);
    entry.insert("id".into(), json!(participant.id));
    entry.insert("name".into(), json!(participant.name.trim()));
    if let Some(alias) = present(participant.alias.as_deref()) {
        entry.insert("alias".into(), json!(alias));
    }
    if !participant.addresses.is_empty() {
        entry.insert("addresses".into(), json!(participant.addresses));
    }
    if let Some(contact) = present(participant.contact_id.as_deref()) {
        entry.insert("contactId".into(), json!(contact));
    }
    if participant.is_self {
        entry.insert("isSelf".into(), json!(true));
    }
    if let Some(same) = present(participant.same_as.as_deref()) {
        entry.insert("sameAs".into(), json!(same));
    }
    Value::Object(entry)
}

pub fn chat_conversation_parse(id: &str, raw: &str) -> CoreChatConversation {
    let object = upgraded(CorePayloadKind::ChatConversation, as_object(raw));
    let readable = object.as_ref().map(declared_readable).unwrap_or(true);
    let object = object.unwrap_or_default();
    let source = object.get("source").and_then(Value::as_object);
    CoreChatConversation {
        id: id.to_string(),
        title: trimmed(&object, "title").unwrap_or_else(|| UNTITLED_CONVERSATION_TITLE.into()),
        color: trimmed(&object, "color"),
        source: source
            .map(|source| CoreChatSource {
                format: trimmed(source, "format").unwrap_or_default(),
                key: trimmed(source, "key").unwrap_or_default(),
                imported_at: strings(source.get("importedAt")),
            })
            .unwrap_or_default(),
        time_zone: trimmed(&object, "timeZone"),
        platform: trimmed(&object, "platform"),
        collection_id: trimmed(&object, "collectionId").unwrap_or_else(default_chat_collection_id),
        merged_into: trimmed(&object, "mergedInto").filter(|into| into != id),
        participants: object
            .get("participants")
            .and_then(Value::as_array)
            .map(|entries| entries.iter().filter_map(parse_participant).collect())
            .unwrap_or_default(),
        message_count: count(&object, "messageCount"),
        media_count: count(&object, "mediaCount"),
        first_at: trimmed(&object, "firstAt"),
        last_at: trimmed(&object, "lastAt"),
        last_preview: trimmed(&object, "lastPreview"),
        created_at: trimmed(&object, "createdAt"),
        updated_at: trimmed(&object, "updatedAt"),
        trashed_at: crate::trash::stored_trashed_at(CorePayloadKind::ChatConversation, &object),
        readable,
        raw: raw.to_string(),
    }
}

pub fn chat_conversation_write(
    draft: &CoreChatConversationDraft,
    now: &str,
) -> Result<String, CoreError> {
    refuse_newer_major(draft.raw.as_deref())?;

    let mut fields = Map::new();
    fields.insert("@type".into(), json!("ChatConversation"));
    fields.insert("version".into(), json!(PAYLOAD_SCHEMA_VERSION));
    fields.insert("title".into(), json!(draft.title.trim()));
    if let Some(color) = present(draft.color.as_deref()) {
        fields.insert("color".into(), json!(color));
    }
    fields.insert(
        "source".into(),
        json!({
            "format": draft.source.format,
            "key": draft.source.key,
            "importedAt": draft.source.imported_at,
        }),
    );
    if let Some(zone) = present(draft.time_zone.as_deref()) {
        fields.insert("timeZone".into(), json!(zone));
    }
    for (key, value) in [
        ("platform", draft.platform.as_deref()),
        ("collectionId", Some(draft.collection_id.as_str())),
        ("mergedInto", draft.merged_into.as_deref()),
    ] {
        if let Some(value) = present(value) {
            fields.insert(key.into(), json!(value));
        }
    }
    fields.insert(
        "participants".into(),
        Value::Array(draft.participants.iter().map(participant_json).collect()),
    );
    fields.insert("messageCount".into(), json!(draft.message_count));
    fields.insert("mediaCount".into(), json!(draft.media_count));
    for (key, value) in [("firstAt", &draft.first_at), ("lastAt", &draft.last_at)] {
        if let Some(value) = present(value.as_deref()) {
            fields.insert(key.into(), json!(value));
        }
    }
    if let Some(preview) = present(draft.last_preview.as_deref()) {
        let preview: String = preview.chars().take(CHAT_PREVIEW_CHARS).collect();
        fields.insert("lastPreview".into(), json!(preview));
    }
    stamp(&mut fields, draft.raw.as_deref(), now);
    Ok(write_payload(
        draft.raw.as_deref(),
        Value::Object(fields),
        CHAT_CONVERSATION_KEYS,
    ))
}

/// The collection every account has. A conversation filed nowhere is in it.
pub fn default_chat_collection_id() -> String {
    sealbook_protocol::DEFAULT_CHAT_COLLECTION_ID.to_string()
}

pub fn chat_collection_parse(id: &str, raw: &str) -> CoreChatCollection {
    let object = upgraded(CorePayloadKind::ChatCollection, as_object(raw));
    let readable = object.as_ref().map(declared_readable).unwrap_or(true);
    let object = object.unwrap_or_default();
    // The default one cannot be removed or buried, whatever a payload says.
    let default = id == default_chat_collection_id();
    let untitled = if default {
        DEFAULT_CHAT_COLLECTION_NAME
    } else {
        UNTITLED_CHAT_COLLECTION_NAME
    };
    CoreChatCollection {
        id: id.to_string(),
        name: trimmed(&object, "name").unwrap_or_else(|| untitled.into()),
        parent_id: trimmed(&object, "parentId").filter(|_| !default),
        color: trimmed(&object, "color"),
        archived: !default && object.get("archived").and_then(Value::as_bool) == Some(true),
        created_at: trimmed(&object, "createdAt"),
        updated_at: trimmed(&object, "updatedAt"),
        trashed_at: crate::trash::stored_trashed_at(CorePayloadKind::ChatCollection, &object)
            .filter(|_| !default),
        readable,
        raw: raw.to_string(),
    }
}

pub fn chat_collection_write(
    draft: &CoreChatCollectionDraft,
    now: &str,
) -> Result<String, CoreError> {
    refuse_newer_major(draft.raw.as_deref())?;

    let mut fields = Map::new();
    fields.insert("@type".into(), json!("ChatCollection"));
    fields.insert("version".into(), json!(PAYLOAD_SCHEMA_VERSION));
    fields.insert("name".into(), json!(draft.name.trim()));
    for (key, value) in [("parentId", &draft.parent_id), ("color", &draft.color)] {
        if let Some(value) = present(value.as_deref()) {
            fields.insert(key.into(), json!(value));
        }
    }
    if draft.archived {
        fields.insert("archived".into(), json!(true));
    }
    stamp(&mut fields, draft.raw.as_deref(), now);
    Ok(write_payload(
        draft.raw.as_deref(),
        Value::Object(fields),
        CHAT_COLLECTION_KEYS,
    ))
}

fn parse_media(value: &Value) -> Option<CoreChatMedia> {
    Some(CoreChatMedia {
        file: value.get("file").and_then(parse_attachment)?,
        preview: value.get("preview").and_then(parse_attachment),
    })
}

pub fn chat_part_parse(id: &str, raw: &str) -> CoreChatPart {
    let object = upgraded(CorePayloadKind::ChatPart, as_object(raw));
    let readable = object.as_ref().map(declared_readable).unwrap_or(true);
    let object = object.unwrap_or_default();
    CoreChatPart {
        id: id.to_string(),
        conversation_id: trimmed(&object, "conversationId").unwrap_or_default(),
        index: count(&object, "index"),
        first_at: trimmed(&object, "firstAt"),
        last_at: trimmed(&object, "lastAt"),
        message_count: count(&object, "messageCount"),
        transcript: object.get("transcript").and_then(parse_attachment),
        media: object
            .get("media")
            .and_then(Value::as_array)
            .map(|entries| entries.iter().filter_map(parse_media).collect())
            .unwrap_or_default(),
        trashed_at: crate::trash::stored_trashed_at(CorePayloadKind::ChatPart, &object),
        readable,
        raw: raw.to_string(),
    }
}

pub fn chat_part_write(draft: &CoreChatPartDraft, now: &str) -> Result<String, CoreError> {
    if draft.conversation_id.trim().is_empty() {
        return Err(CoreError::malformed("a chat part needs its conversation"));
    }
    if draft.media.len() > CHAT_PART_MAX_MEDIA as usize {
        return Err(CoreError::malformed("a chat part holds too many files"));
    }

    let mut fields = Map::new();
    fields.insert("@type".into(), json!("ChatPart"));
    fields.insert("version".into(), json!(PAYLOAD_SCHEMA_VERSION));
    fields.insert("conversationId".into(), json!(draft.conversation_id.trim()));
    fields.insert("index".into(), json!(draft.index));
    for (key, value) in [("firstAt", &draft.first_at), ("lastAt", &draft.last_at)] {
        if let Some(value) = present(value.as_deref()) {
            fields.insert(key.into(), json!(value));
        }
    }
    fields.insert("messageCount".into(), json!(draft.message_count));
    fields.insert("transcript".into(), attachment_json(&draft.transcript));
    let media: Vec<Value> = draft
        .media
        .iter()
        .map(|media| {
            let mut entry = Map::new();
            entry.insert("file".into(), attachment_json(&media.file));
            if let Some(preview) = &media.preview {
                entry.insert("preview".into(), attachment_json(preview));
            }
            Value::Object(entry)
        })
        .collect();
    fields.insert("media".into(), Value::Array(media));
    stamp(&mut fields, None, now);
    Ok(write_payload(None, Value::Object(fields), CHAT_PART_KEYS))
}

/// `raw`, a stored part, once messages were deleted from it: its transcript is
/// now `transcript`, still showing `message_count` messages, and the files in
/// `dropped` are gone from its media. Everything else is kept as stored.
pub fn chat_part_without(
    raw: &str,
    transcript: &CoreNoteAttachment,
    message_count: u32,
    dropped: &HashSet<String>,
    now: &str,
) -> Result<String, CoreError> {
    refuse_newer_major(Some(raw))?;
    let mut fields = upgraded(CorePayloadKind::ChatPart, as_object(raw))
        .ok_or_else(|| CoreError::malformed("a chat part is not a JSON object"))?;
    if let Some(Value::Array(media)) = fields.get_mut("media") {
        media.retain(|entry| {
            entry
                .pointer("/file/id")
                .and_then(Value::as_str)
                .is_none_or(|id| !dropped.contains(id))
        });
    }
    fields.insert("messageCount".into(), json!(message_count));
    fields.insert("transcript".into(), attachment_json(transcript));
    stamp(&mut fields, Some(raw), now);
    Ok(write_payload(
        Some(raw),
        Value::Object(fields),
        CHAT_PART_KEYS,
    ))
}

/// The plaintext of a transcript blob.
pub fn chat_transcript_write(messages: &[CoreChatMessage]) -> String {
    json!({ "v": TRANSCRIPT_VERSION, "messages": messages }).to_string()
}

/// Reads a transcript, skipping a message it cannot read. A newer major version
/// is refused rather than half shown.
pub fn chat_transcript_parse(raw: &str) -> Result<Vec<CoreChatMessage>, CoreError> {
    let mut object =
        as_object(raw).ok_or_else(|| CoreError::malformed("transcript is not a JSON object"))?;
    let version = object.get("v").and_then(Value::as_u64);
    if version != Some(TRANSCRIPT_VERSION) {
        return Err(CoreError::PayloadSchema {
            declared: version.map(|v| v.to_string()).unwrap_or_default(),
        });
    }
    let Some(Value::Array(entries)) = object.remove("messages") else {
        return Err(CoreError::malformed("transcript has no messages"));
    };
    Ok(entries
        .into_iter()
        .filter_map(|entry| serde_json::from_value(entry).ok())
        .collect())
}

/// A stored conversation or part, as a host holds it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatRow {
    pub id: String,
    pub raw: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMediaFile {
    pub id: String,
    pub media: CoreChatMedia,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMediaFolder {
    pub id: String,
    pub conversation_id: String,
    pub name: String,
    pub files: Vec<CoreChatMediaFile>,
}

/// The id of the virtual root folder. Never stored, so it only has to differ
/// from every object id.
pub fn chat_media_root_id() -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, b"sealbook.chat-media").to_string()
}

fn virtual_id(conversation: &str, name: &str) -> String {
    let namespace = Uuid::new_v5(&Uuid::NAMESPACE_OID, conversation.as_bytes());
    Uuid::new_v5(&namespace, name.as_bytes()).to_string()
}

/// The folders Drive shows under [`CHAT_MEDIA_FOLDER_NAME`]: one per
/// conversation that is not in the trash and has media, by title. A caller
/// leaves out conversations that a trashed collection hides.
pub fn chat_media_tree(
    conversations: &[CoreChatRow],
    parts: &[CoreChatRow],
) -> Vec<CoreChatMediaFolder> {
    let mut by_conversation: HashMap<String, Vec<CoreChatPart>> = HashMap::new();
    for row in parts {
        let part = chat_part_parse(&row.id, &row.raw);
        if part.trashed_at.is_none() && !part.media.is_empty() {
            by_conversation
                .entry(part.conversation_id.clone())
                .or_default()
                .push(part);
        }
    }
    let conversations: Vec<CoreChatConversation> = conversations
        .iter()
        .map(|row| chat_conversation_parse(&row.id, &row.raw))
        .filter(|conversation| conversation.trashed_at.is_none())
        .collect();
    let shown: Vec<&CoreChatConversation> = conversations.iter().collect();
    let mut folders: Vec<CoreChatMediaFolder> = crate::chat_threads(&shown)
        .into_iter()
        .filter_map(|thread| {
            let mut seen = HashSet::new();
            let mut files = Vec::new();
            for source in &thread.sources {
                let Some(mut parts) = by_conversation.remove(&source.id) else {
                    continue;
                };
                parts.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
                files.extend(
                    parts
                        .into_iter()
                        .flat_map(|part| part.media)
                        .filter(|media| seen.insert(media.file.id.clone()))
                        .map(|media| CoreChatMediaFile {
                            id: virtual_id(&source.id, &media.file.id),
                            media,
                        }),
                );
            }
            if files.is_empty() {
                return None;
            }
            let conversation = thread.conversation;
            Some(CoreChatMediaFolder {
                id: virtual_id(&conversation.id, "folder"),
                conversation_id: conversation.id,
                name: conversation.title,
                files,
            })
        })
        .collect();
    folders.sort_by_cached_key(|folder| (crate::order::name_key(&folder.name), folder.id.clone()));
    folders
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::{
        CoreChatConversation, CoreChatConversationDraft, CoreChatMediaFolder, CoreChatMessage,
        CoreChatPart, CoreChatPartDraft, CoreChatRow,
    };
    use crate::CoreError;

    #[uniffi::export(name = "chat_conversation_keys")]
    pub fn chat_conversation_keys() -> Vec<String> {
        super::CHAT_CONVERSATION_KEYS
            .iter()
            .map(|key| key.to_string())
            .collect()
    }

    #[uniffi::export(name = "chat_part_keys")]
    pub fn chat_part_keys() -> Vec<String> {
        super::CHAT_PART_KEYS
            .iter()
            .map(|key| key.to_string())
            .collect()
    }

    #[uniffi::export(name = "chat_conversation_parse")]
    pub fn chat_conversation_parse(id: String, raw: String) -> CoreChatConversation {
        super::chat_conversation_parse(&id, &raw)
    }

    #[uniffi::export(name = "chat_conversation_write")]
    pub fn chat_conversation_write(
        draft: CoreChatConversationDraft,
        now: String,
    ) -> Result<String, CoreError> {
        super::chat_conversation_write(&draft, &now)
    }

    #[uniffi::export(name = "chat_part_parse")]
    pub fn chat_part_parse(id: String, raw: String) -> CoreChatPart {
        super::chat_part_parse(&id, &raw)
    }

    #[uniffi::export(name = "chat_part_write")]
    pub fn chat_part_write(draft: CoreChatPartDraft, now: String) -> Result<String, CoreError> {
        super::chat_part_write(&draft, &now)
    }

    #[uniffi::export(name = "chat_transcript_write")]
    pub fn chat_transcript_write(messages: Vec<CoreChatMessage>) -> String {
        super::chat_transcript_write(&messages)
    }

    #[uniffi::export(name = "chat_thread_order")]
    pub fn chat_thread_order(messages: Vec<CoreChatMessage>) -> Vec<CoreChatMessage> {
        super::chat_thread_order(messages)
    }

    /// `parts` in the order of their first message.
    #[uniffi::export(name = "chat_part_page_start")]
    pub fn chat_part_page_start(parts: Vec<super::CoreChatRow>, from: u32) -> u32 {
        let parsed: Vec<_> = parts
            .iter()
            .map(|row| super::chat_part_parse(&row.id, &row.raw))
            .collect();
        let parsed: Vec<_> = parsed.iter().collect();
        super::chat_part_page_start(&parsed, from as usize) as u32
    }

    #[uniffi::export(name = "chat_transcript_parse")]
    pub fn chat_transcript_parse(raw: String) -> Result<Vec<CoreChatMessage>, CoreError> {
        super::chat_transcript_parse(&raw)
    }

    #[uniffi::export(name = "chat_media_root_id")]
    pub fn chat_media_root_id() -> String {
        super::chat_media_root_id()
    }

    #[uniffi::export(name = "chat_platform_value")]
    pub fn chat_platform_value(typed: String) -> Option<String> {
        super::chat_platform_value(&typed)
    }

    #[uniffi::export(name = "default_chat_collection_id")]
    pub fn default_chat_collection_id() -> String {
        super::default_chat_collection_id()
    }

    #[uniffi::export(name = "chat_collection_parse")]
    pub fn chat_collection_parse(id: String, raw: String) -> super::CoreChatCollection {
        super::chat_collection_parse(&id, &raw)
    }

    #[uniffi::export(name = "chat_collection_write")]
    pub fn chat_collection_write(
        draft: super::CoreChatCollectionDraft,
        now: String,
    ) -> Result<String, CoreError> {
        super::chat_collection_write(&draft, &now)
    }

    #[uniffi::export(name = "chat_media_tree")]
    pub fn chat_media_tree(
        conversations: Vec<CoreChatRow>,
        parts: Vec<CoreChatRow>,
    ) -> Vec<CoreChatMediaFolder> {
        super::chat_media_tree(&conversations, &parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-07T12:00:00Z";

    #[test]
    fn a_typed_platform_is_tidied_and_known_apps_become_their_key() {
        let value = |typed| chat_platform_value(typed);
        assert_eq!(value("  sIgNaL "), Some("signal".into()));
        assert_eq!(value("Sms"), Some("sms".into()));
        assert_eq!(value(" Google \n  Chat\u{7} "), Some("Google Chat".into()));
        assert_eq!(value(" \t "), None);
        let long = value(&"é".repeat(100)).unwrap();
        assert_eq!(long.chars().count(), CHAT_PLATFORM_MAX_CHARS);
    }

    #[test]
    fn a_collection_is_archived_only_when_written_so_and_never_the_default() {
        let mut draft = CoreChatCollectionDraft {
            name: "Old".into(),
            ..Default::default()
        };
        let written = chat_collection_write(&draft, NOW).unwrap();
        assert!(!written.contains("archived"));
        assert!(!chat_collection_parse("c", &written).archived);

        draft.archived = true;
        let written = chat_collection_write(&draft, NOW).unwrap();
        let read = chat_collection_parse("c", &written);
        assert!(read.archived);
        assert!(read.draft().archived);
        assert!(!chat_collection_parse(&default_chat_collection_id(), &written).archived);
    }

    #[test]
    fn a_collection_a_platform_and_an_alias_survive_a_round_trip() {
        let collection = chat_collection_parse(
            "c",
            &chat_collection_write(
                &CoreChatCollectionDraft {
                    name: " Family ".into(),
                    parent_id: Some("top".into()),
                    ..Default::default()
                },
                NOW,
            )
            .unwrap(),
        );
        assert_eq!(collection.name, "Family");
        assert_eq!(collection.parent_id.as_deref(), Some("top"));

        let mut draft = CoreChatConversationDraft {
            title: "Bo".into(),
            source: CoreChatSource {
                format: "csv".into(),
                ..Default::default()
            },
            participants: vec![CoreChatParticipant {
                id: "p1".into(),
                name: "+44 7700 900123".into(),
                alias: Some("Bo".into()),
                ..Default::default()
            }],
            collection_id: "c".into(),
            ..Default::default()
        };
        let read = |draft: &CoreChatConversationDraft| {
            chat_conversation_parse("t", &chat_conversation_write(draft, NOW).unwrap())
        };
        let plain = read(&draft);
        assert_eq!(plain.platform_key(), None);
        assert_eq!(plain.collection_id, "c");
        assert_eq!(plain.participants[0].shown_name(), "Bo");
        assert_eq!(plain.participants[0].name, "+44 7700 900123");

        draft.platform = Some("signal".into());
        assert_eq!(read(&draft).platform_key(), Some("signal"));
        draft.platform = None;
        draft.source.format = "sms-backup".into();
        assert_eq!(read(&draft).platform_key(), Some("sms"));
    }

    #[test]
    fn restoring_a_conversation_from_a_trashed_collection_takes_it_out() {
        let draft = CoreChatConversationDraft {
            title: "Bo".into(),
            collection_id: "c".into(),
            ..Default::default()
        };
        let raw = chat_conversation_write(&draft, NOW).unwrap();
        let rehome = crate::TrashRehome {
            clear_parent: true,
            container_id: None,
        };
        let restored =
            crate::trash_restore_write(CorePayloadKind::ChatConversation, &raw, Some(&rehome))
                .unwrap();
        assert_eq!(
            chat_conversation_parse("t", &restored).collection_id,
            default_chat_collection_id()
        );
    }

    #[test]
    fn the_default_collection_cannot_be_removed_or_buried() {
        let default = default_chat_collection_id();
        let bare = chat_collection_parse(&default, "{}");
        assert_eq!(bare.name, DEFAULT_CHAT_COLLECTION_NAME);

        let stored = chat_collection_parse(
            &default,
            r#"{"name":"Inbox","parentId":"c","trashedAt":"2026-12-07T12:00:00Z"}"#,
        );
        assert_eq!(stored.name, "Inbox");
        assert_eq!((stored.parent_id, stored.trashed_at), (None, None));
    }

    fn attachment(id: &str) -> CoreNoteAttachment {
        CoreNoteAttachment {
            id: id.into(),
            filename: format!("{id}.jpg"),
            mime_type: "image/jpeg".into(),
            byte_size: 10,
            adk: "k".into(),
            content_hash: "h".into(),
            chunk_size: 4,
            chunk_count: 1,
            extra: "{}".into(),
            ..Default::default()
        }
    }

    fn part(conversation: &str, index: u32, media: &[&str]) -> CoreChatRow {
        let draft = CoreChatPartDraft {
            conversation_id: conversation.into(),
            index,
            transcript: attachment("t"),
            media: media
                .iter()
                .map(|id| CoreChatMedia {
                    file: attachment(id),
                    preview: None,
                })
                .collect(),
            ..Default::default()
        };
        CoreChatRow {
            id: format!("part-{conversation}-{index}"),
            raw: chat_part_write(&draft, NOW).unwrap(),
        }
    }

    fn conversation(id: &str, title: &str) -> CoreChatRow {
        let draft = CoreChatConversationDraft {
            title: title.into(),
            ..Default::default()
        };
        CoreChatRow {
            id: id.into(),
            raw: chat_conversation_write(&draft, NOW).unwrap(),
        }
    }

    #[test]
    fn a_transcript_round_trips_and_reads_a_later_kind_as_text() {
        let messages = vec![CoreChatMessage {
            seq: 1,
            at: "2026-01-02T03:04:00".into(),
            from: Some("p1".into()),
            text: "hello".into(),
            reply_to: Some(0),
            ..Default::default()
        }];
        let written = chat_transcript_write(&messages);
        assert_eq!(chat_transcript_parse(&written).unwrap(), messages);

        let later =
            r#"{"v":1,"messages":[{"seq":2,"at":"x","kind":"poll","text":"q"},{"at":"y"}]}"#;
        let read = chat_transcript_parse(later).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].kind, CoreChatMessageKind::Text);
        assert!(chat_transcript_parse(r#"{"v":2,"messages":[]}"#).is_err());
    }

    #[test]
    fn the_media_tree_orders_parts_and_leaves_out_the_trash() {
        let mut trashed = conversation("c2", "Gone");
        trashed.raw = crate::trash_write(CorePayloadKind::ChatConversation, &trashed.raw, NOW)
            .expect("writes");
        let conversations = [
            conversation("c1", "Anna"),
            trashed,
            conversation("c3", "Empty"),
        ];
        let parts = [
            part("c1", 1, &["b", "a"]),
            part("c1", 0, &["a"]),
            part("c2", 0, &["z"]),
            part("c3", 0, &[]),
        ];
        let tree = chat_media_tree(&conversations, &parts);
        assert_eq!(tree.len(), 1);
        let ids: Vec<_> = tree[0]
            .files
            .iter()
            .map(|f| f.media.file.id.as_str())
            .collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(tree, chat_media_tree(&conversations, &parts));
    }

    #[test]
    fn a_deleted_message_leaves_only_when_and_who() {
        let message = CoreChatMessage {
            seq: 4,
            at: "2026-01-02T03:04:00".into(),
            from: Some("p1".into()),
            text: "secret".into(),
            media: vec!["a".into()],
            reply_to: Some(2),
            replaces: Some(1),
            ..Default::default()
        };
        let written = chat_transcript_write(&[message.removed()]);
        assert!(!written.contains("secret") && !written.contains("media"));
        let read = chat_transcript_parse(&written).unwrap().remove(0);
        assert!(read.removed && read.kind == CoreChatMessageKind::Deleted);
        assert_eq!((read.seq, read.replaces), (4, Some(1)));
        assert_eq!(read.from.as_deref(), Some("p1"));
        assert!(!chat_transcript_write(&[message]).contains("removed"));
    }

    #[test]
    fn deleting_from_a_part_drops_its_files_and_keeps_what_it_does_not_know() {
        let mut stored: Value = serde_json::from_str(&part("c", 3, &["a", "b"]).raw).expect("json");
        stored["later"] = json!("kept");
        stored["media"][1]["note"] = json!("kept too");
        // An entry this build cannot read may still name a file.
        stored["media"]
            .as_array_mut()
            .unwrap()
            .push(json!({"blob": {"adk": "k"}}));

        let dropped = HashSet::from(["a".to_string()]);
        let written = chat_part_without(
            &stored.to_string(),
            &attachment("new"),
            7,
            &dropped,
            "2027-01-01T00:00:00Z",
        )
        .unwrap();
        let read = chat_part_parse("p", &written);
        assert_eq!((read.index, read.message_count), (3, 7));
        assert_eq!(read.transcript.unwrap().id, "new");
        assert_eq!(read.media.len(), 1);
        let value: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(value["later"], "kept");
        assert_eq!(value["media"][0]["note"], "kept too");
        assert_eq!(value["media"].as_array().unwrap().len(), 2);
        assert_eq!(value["createdAt"], NOW);
        assert_eq!(value["updatedAt"], "2027-01-01T00:00:00Z");

        stored["version"] = json!("9.0");
        assert!(
            chat_part_without(&stored.to_string(), &attachment("new"), 7, &dropped, NOW).is_err()
        );
    }

    #[test]
    fn a_part_names_every_blob_to_the_sweep() {
        let draft = CoreChatPartDraft {
            conversation_id: "c".into(),
            transcript: attachment("00000000-0000-4000-8000-000000000001"),
            media: vec![CoreChatMedia {
                file: attachment("00000000-0000-4000-8000-000000000002"),
                preview: Some(attachment("00000000-0000-4000-8000-000000000003")),
            }],
            ..Default::default()
        };
        let raw = chat_part_write(&draft, NOW).unwrap();
        let found = crate::attachment_references(CHAT_PART_CONTENT_TYPE, &raw);
        assert_eq!(found.ids.len(), 3);
        assert_eq!(found.unread, 0);
        assert_eq!(
            crate::attachment_references(CHAT_PART_CONTENT_TYPE, "{").unread,
            1
        );
    }
}
