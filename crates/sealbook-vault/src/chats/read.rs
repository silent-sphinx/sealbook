//! Reading the archive back: transcripts, search and export.
//!
//! A transcript is fetched into the ciphertext cache the drive uses and opened
//! on every read from disk. Decoded messages are only ever held in memory, and
//! go with the session. Opening a cached chunk needs nothing from the server,
//! so downloaded history reads offline.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use sealbook_client::{file_part, verify_download, LocalState, UploadedAttachment};
use sealbook_core::{
    chat_transcript_parse, safe_file_name, CoreChatConversation, CoreChatMessage,
    CoreChatMessageKind, CoreNoteAttachment, CHAT_PART_MAX_TRANSCRIPT_BYTES,
};
use serde_json::json;
use uuid::Uuid;

use super::{reference_of, thread, threads, ChatThread};
use crate::model::VaultModel;
use crate::transfers::{chunk, free_name, reading_client, write_file, ChunkCache, Writing};
use crate::unfinished::Unfinished;
use crate::{quarantine, VaultError};

const HELD_TRANSCRIPTS: usize = 8;
const MAX_HITS: usize = 500;
const SNIPPET_CHARS: usize = 160;
const SNIPPET_LEAD: usize = 40;

/// The most recently read transcripts, decoded.
pub(crate) type Transcripts = Rc<RefCell<VecDeque<(Uuid, Arc<Vec<CoreChatMessage>>)>>>;

pub(crate) struct Reader {
    pub state: LocalState,
    pub pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    pub cache: ChunkCache,
    pub held: Transcripts,
}

pub(super) fn unreadable() -> VaultError {
    VaultError::File("these messages cannot be read on this device".into())
}

impl Reader {
    pub async fn transcript(
        &self,
        entry: &CoreNoteAttachment,
    ) -> Result<Arc<Vec<CoreChatMessage>>, VaultError> {
        let reference = reference_of(entry).ok_or_else(unreadable)?;
        let id = reference.attachment_id;
        if let Some((_, held)) = self.held.borrow().iter().find(|(held, _)| *held == id) {
            return Ok(held.clone());
        }
        let bytes = self.bytes(&reference).await?;
        let text = String::from_utf8(bytes).map_err(|_| unreadable())?;
        let messages = Arc::new(chat_transcript_parse(&text)?);
        let mut held = self.held.borrow_mut();
        held.push_back((id, messages.clone()));
        while held.len() > HELD_TRANSCRIPTS {
            held.pop_front();
        }
        Ok(messages)
    }

    async fn bytes(&self, reference: &UploadedAttachment) -> Result<Vec<u8>, VaultError> {
        if reference.byte_size > 4 * u64::from(CHAT_PART_MAX_TRANSCRIPT_BYTES) {
            return Err(unreadable());
        }
        let client = reading_client(self.state.clone(), self.pinned.clone())?;
        let mut bytes = Vec::new();
        let mut digests = Vec::new();
        let mut decrypted = 0;
        for index in 0..reference.chunk_count {
            let plaintext = chunk(&client, &self.cache, reference, index).await?;
            digests.push(sealbook_core::attachment_chunk_digest(&plaintext));
            decrypted += plaintext.len() as u64;
            bytes.extend_from_slice(file_part(reference, index, &plaintext));
        }
        verify_download(reference, &digests, decrypted)?;
        Ok(bytes)
    }

    fn downloaded(&self, entry: &CoreNoteAttachment) -> bool {
        reference_of(entry).is_some_and(|reference| {
            (0..reference.chunk_count).all(|index| self.cache.has(reference.attachment_id, index))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatHit {
    pub conversation_id: String,
    pub part_id: String,
    pub seq: u64,
    pub at: String,
    /// A participant id.
    pub from: Option<String>,
    pub snippet: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatSearch {
    /// Newest first within each conversation.
    pub hits: Vec<ChatHit>,
    /// Conversations with history that is not on this device, or would not
    /// open.
    pub unsearched: Vec<String>,
    /// Whether the search stopped at the most it returns.
    pub truncated: bool,
}

/// The threads that show, newest first, or the one holding `only`.
fn shown(model: &VaultModel, only: Option<&str>) -> Vec<ChatThread> {
    let mut found = match only {
        Some(id) => thread(model, id).into_iter().collect(),
        None => threads(model),
    };
    found.sort_by(|a, b| {
        let (a, b) = (&a.conversation, &b.conversation);
        b.last_at.cmp(&a.last_at).then_with(|| a.id.cmp(&b.id))
    });
    found
}

/// The part of `text` around the first match of `needle`, which is lowercase.
fn snippet(text: &str, needle: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let at = lower.find(needle)?;
    // Lowercasing can change lengths, so the place is counted in characters.
    let start = lower[..at].chars().count().saturating_sub(SNIPPET_LEAD);
    Some(text.chars().skip(start).take(SNIPPET_CHARS).collect())
}

/// Searches one conversation, fetching what is missing, or all of them as far
/// as they are downloaded.
pub(crate) async fn search(
    reader: &Reader,
    model: &VaultModel,
    query: &str,
    only: Option<&str>,
) -> ChatSearch {
    let mut found = ChatSearch::default();
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return found;
    }
    for chat in shown(model, only) {
        let mut missed = false;
        let mut superseded = HashSet::new();
        let mut matches = Vec::new();
        let mut held_in = HashMap::new();
        for part in chat.parts.iter().rev() {
            // Reading from the cache never waits, and the vault shares this
            // thread.
            tokio::task::yield_now().await;
            let transcript = part
                .transcript
                .as_ref()
                .filter(|entry| only.is_some() || reader.downloaded(entry));
            let messages = match transcript {
                Some(entry) => reader.transcript(entry).await.ok(),
                None => None,
            };
            let Some(messages) = messages else {
                missed = true;
                continue;
            };
            let messages = chat.adopt(part, &messages);
            superseded.extend(messages.iter().filter_map(|m| m.replaces));
            for message in messages.into_iter().rev() {
                if snippet(&message.text, &needle).is_none() {
                    continue;
                }
                if found.hits.len() + matches.len() >= MAX_HITS {
                    found.truncated = true;
                    break;
                }
                held_in.insert(message.seq, part.id.clone());
                matches.push(message);
            }
        }
        matches.retain(|message| !superseded.contains(&message.seq));
        // What replaced them has been dealt with, so only copies are left to
        // drop.
        for message in &mut matches {
            message.replaces = None;
        }
        let mut matches = chat.order(matches);
        matches.sort_by(|a, b| b.at.cmp(&a.at).then(b.seq.cmp(&a.seq)));
        found.hits.extend(matches.into_iter().filter_map(|message| {
            Some(ChatHit {
                conversation_id: chat.conversation.id.clone(),
                part_id: held_in.get(&message.seq)?.clone(),
                seq: message.seq,
                snippet: snippet(&message.text, &needle)?,
                at: message.at,
                from: message.from,
            })
        }));
        if missed {
            found.unsearched.push(chat.conversation.id.clone());
        }
        if found.truncated {
            break;
        }
    }
    found
}

/// Downloads every transcript not yet on this device, and answers with how
/// many it fetched.
pub(crate) async fn prefetch(reader: &Reader, model: &VaultModel) -> Result<u32, VaultError> {
    let mut fetched = 0;
    for chat in shown(model, None) {
        for part in &chat.parts {
            let Some(entry) = &part.transcript else {
                continue;
            };
            if reader.downloaded(entry) {
                continue;
            }
            let reference = reference_of(entry).ok_or_else(unreadable)?;
            reader.bytes(&reference).await?;
            fetched += 1;
        }
    }
    Ok(fetched)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    Csv,
    Json,
}

fn io(error: std::io::Error) -> VaultError {
    VaultError::File(error.to_string())
}

/// A CSV field that a spreadsheet will not run as a formula: the text of a
/// message is written by other people.
fn csv_field(value: &str) -> String {
    let guard = match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => "'",
        _ => "",
    };
    format!("\"{guard}{}\"", value.replace('"', "\"\""))
}

fn kind_name(kind: CoreChatMessageKind) -> &'static str {
    match kind {
        CoreChatMessageKind::Text => "text",
        CoreChatMessageKind::Media => "media",
        CoreChatMessageKind::System => "system",
        CoreChatMessageKind::Call => "call",
        CoreChatMessageKind::Deleted => "deleted",
    }
}

fn render(
    chat: &CoreChatConversation,
    messages: &[CoreChatMessage],
    files: &HashMap<String, String>,
    format: ExportFormat,
) -> String {
    let names: HashMap<&str, &str> = chat
        .participants
        .iter()
        .map(|person| (person.id.as_str(), person.shown_name()))
        .collect();
    let sender = |message: &CoreChatMessage| {
        message
            .from
            .as_deref()
            .and_then(|from| names.get(from).copied())
            .unwrap_or_default()
            .to_string()
    };
    let attached = |message: &CoreChatMessage| {
        message
            .media
            .iter()
            .filter_map(|id| files.get(id).cloned())
            .collect::<Vec<_>>()
    };
    match format {
        ExportFormat::Text => {
            let mut out = format!("{}\n\n", chat.title);
            for message in messages {
                let from = sender(message);
                let colon = if from.is_empty() { "" } else { ": " };
                out.push_str(&format!(
                    "[{}] {from}{colon}{}\n",
                    message.at,
                    message.text.replace('\n', "\n    ")
                ));
                for file in attached(message) {
                    out.push_str(&format!("    <{file}>\n"));
                }
            }
            out
        }
        ExportFormat::Csv => {
            let mut out = String::from("time,sender,type,text,files\r\n");
            for message in messages {
                let row = [
                    csv_field(&message.at),
                    csv_field(&sender(message)),
                    csv_field(kind_name(message.kind)),
                    csv_field(&message.text),
                    csv_field(&attached(message).join("; ")),
                ];
                out.push_str(&row.join(","));
                out.push_str("\r\n");
            }
            out
        }
        ExportFormat::Json => json!({
            "title": chat.title,
            "timeZone": chat.time_zone,
            "participants": chat.participants.iter().map(|person| json!({
                "id": person.id,
                "name": person.shown_name(),
                "addresses": person.addresses,
                "isSelf": person.is_self,
            })).collect::<Vec<_>>(),
            "messages": messages.iter().map(|message| {
                let mut row = serde_json::to_value(message).unwrap_or_default();
                if !message.media.is_empty() {
                    row["media"] = json!(attached(message));
                }
                row
            }).collect::<Vec<_>>(),
        })
        .to_string(),
    }
}

/// Writes a conversation and its files into a new folder in `dir`, and answers
/// with that folder, which has its name only once it is whole. Nothing is left
/// behind when any of it fails or is stopped, or after a crash once the app has
/// started again.
pub(crate) async fn export(
    reader: &Reader,
    model: &VaultModel,
    conversation_id: &str,
    dir: &Path,
    account_dir: &Path,
    format: ExportFormat,
) -> Result<PathBuf, VaultError> {
    let Some(chat) = thread(model, conversation_id) else {
        return Err(VaultError::File("the conversation is gone".into()));
    };
    fs::create_dir_all(dir).map_err(io)?;
    let unfinished = Unfinished::start(dir, Some(account_dir))?;
    fs::create_dir(unfinished.path()).map_err(io)?;
    quarantine(unfinished.path());
    write_export(reader, &chat, unfinished.path(), format).await?;
    let folder = free_name(dir, &safe_file_name(&chat.conversation.title));
    unfinished.finish(&folder).map_err(io)?;
    Ok(folder)
}

async fn write_export(
    reader: &Reader,
    chat: &ChatThread,
    folder: &Path,
    format: ExportFormat,
) -> Result<(), VaultError> {
    let mut messages = Vec::new();
    let mut files = HashMap::new();
    let client = reading_client(reader.state.clone(), reader.pinned.clone())?;
    let media_dir = folder.join("media");
    for part in &chat.parts {
        let transcript = part.transcript.as_ref().ok_or_else(unreadable)?;
        let read = reader.transcript(transcript).await?;
        messages.extend(chat.adopt(part, &read));
        for media in &part.media {
            if files.contains_key(&media.file.id) {
                continue;
            }
            let reference = reference_of(&media.file).ok_or_else(unreadable)?;
            let path = free_name(&media_dir, &safe_file_name(&media.file.filename));
            let writing = Writing {
                path: &path,
                modified_at: None,
                private: false,
            };
            fs::create_dir_all(&media_dir).map_err(io)?;
            write_file(&client, &reader.cache, &reference, writing, |_| ()).await?;
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            files.insert(media.file.id.clone(), format!("media/{name}"));
        }
    }
    let name = match format {
        ExportFormat::Text => "messages.txt",
        ExportFormat::Csv => "messages.csv",
        ExportFormat::Json => "messages.json",
    };
    let path = folder.join(name);
    let mut file = fs::File::create(&path).map_err(io)?;
    quarantine(&path);
    let messages = chat.order(messages);
    file.write_all(render(&chat.conversation, &messages, &files, format).as_bytes())
        .map_err(io)?;
    file.sync_all().map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snippet_is_taken_around_the_match() {
        let text = format!("{}NEEDLE and after", "é".repeat(100));
        let cut = snippet(&text, "needle").unwrap();
        assert!(cut.starts_with('é') && cut.contains("NEEDLE"));
        assert!(snippet("İstanbul", "bul").is_some());
        assert!(snippet("nothing", "needle").is_none());
    }

    #[test]
    fn a_message_cannot_become_a_spreadsheet_formula() {
        assert_eq!(csv_field("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_field("+44"), "\"'+44\"");
        assert_eq!(csv_field("hello"), "\"hello\"");
    }
}
