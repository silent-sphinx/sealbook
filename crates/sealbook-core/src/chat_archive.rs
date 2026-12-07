//! The imported chat archive: conversation and part payloads, the transcript
//! they point at, and the read-only media tree Drive shows.
//!
//! A conversation is small and editable. Its messages are not stored in
//! payloads: each part names one transcript blob and the media blobs its
//! messages refer to, so an archive of any size costs a handful of objects. A
//! part is written once and never edited, which is why it has no draft built
//! from a parse: nothing may rewrite its media list from a lenient read.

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

pub use sealbook_protocol::{CHAT_CONVERSATION_CONTENT_TYPE, CHAT_PART_CONTENT_TYPE};

pub const UNTITLED_CONVERSATION_TITLE: &str = "Untitled conversation";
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
    "participants",
    "messageCount",
    "mediaCount",
    "firstAt",
    "lastAt",
    "lastPreview",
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

const PARTICIPANT_KEYS: &[&str] = &["id", "name", "addresses", "contactId", "isSelf"];

/// Where a conversation was imported from. `key` is the thread's identity in
/// that app, which is how a later import of the same thread is recognised.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatSource {
    pub format: String,
    pub key: String,
    #[serde(default)]
    pub imported_at: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatParticipant {
    /// Unique within the conversation; a message's `from` names it.
    pub id: String,
    pub name: String,
    /// Phone numbers, email addresses and handles as the export gave them.
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_id: Option<String>,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatConversation {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub source: CoreChatSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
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
    pub fn draft(&self) -> CoreChatConversationDraft {
        CoreChatConversationDraft {
            title: self.title.clone(),
            color: self.color.clone(),
            source: self.source.clone(),
            time_zone: self.time_zone.clone(),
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
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMedia {
    pub file: CoreNoteAttachment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<CoreNoteAttachment>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
        addresses: strings(object.get("addresses")),
        contact_id: trimmed(object, "contactId"),
        is_self: object.get("isSelf") == Some(&Value::Bool(true)),
        extra: extra_of(object, PARTICIPANT_KEYS),
        id,
    })
}

fn participant_json(participant: &CoreChatParticipant) -> Value {
    let mut entry = entry_with(&participant.extra);
    entry.insert("id".into(), json!(participant.id));
    entry.insert("name".into(), json!(participant.name.trim()));
    if !participant.addresses.is_empty() {
        entry.insert("addresses".into(), json!(participant.addresses));
    }
    if let Some(contact) = present(participant.contact_id.as_deref()) {
        entry.insert("contactId".into(), json!(contact));
    }
    if participant.is_self {
        entry.insert("isSelf".into(), json!(true));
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
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatRow {
    pub id: String,
    pub raw: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreChatMediaFile {
    pub id: String,
    pub media: CoreChatMedia,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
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
/// conversation that is not in the trash and has media, by title.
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
    let mut folders: Vec<CoreChatMediaFolder> = conversations
        .iter()
        .filter_map(|row| {
            let conversation = chat_conversation_parse(&row.id, &row.raw);
            if conversation.trashed_at.is_some() {
                return None;
            }
            let mut parts = by_conversation.remove(&conversation.id)?;
            parts.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
            let mut seen = HashSet::new();
            let files = parts
                .into_iter()
                .flat_map(|part| part.media)
                .filter(|media| seen.insert(media.file.id.clone()))
                .map(|media| CoreChatMediaFile {
                    id: virtual_id(&conversation.id, &media.file.id),
                    media,
                })
                .collect();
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

    #[uniffi::export(name = "chat_transcript_parse")]
    pub fn chat_transcript_parse(raw: String) -> Result<Vec<CoreChatMessage>, CoreError> {
        super::chat_transcript_parse(&raw)
    }

    #[uniffi::export(name = "chat_media_root_id")]
    pub fn chat_media_root_id() -> String {
        super::chat_media_root_id()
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
