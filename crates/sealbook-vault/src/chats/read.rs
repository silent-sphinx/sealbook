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

use sealbook_client::{file_part, verify_download, LocalState, SealbookClient, UploadedAttachment};
use sealbook_core::{
    chat_thread_order, chat_transcript_parse, CoreChatConversation, CoreChatMessage,
    CoreChatMessageKind, CoreChatPart, CoreNoteAttachment, CHAT_PART_MAX_TRANSCRIPT_BYTES,
};
use serde_json::json;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::reference_of;
use crate::model::{Item, VaultModel};
use crate::transfers::{
    chunk, download, free_name, safe_file_name, ChunkCache, DownloadTarget, Internal,
};
use crate::VaultError;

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

fn unreadable() -> VaultError {
    VaultError::File("these messages cannot be read on this device".into())
}

impl Reader {
    fn client(&self) -> Result<SealbookClient, VaultError> {
        Ok(SealbookClient::with_state_and_tls(
            self.state.clone(),
            self.pinned.clone(),
        )?)
    }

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
        let client = self.client()?;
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

/// The conversations that show, newest first.
fn shown<'a>(model: &'a VaultModel, only: Option<&str>) -> Vec<&'a CoreChatConversation> {
    let hidden = crate::trash::hidden(model);
    let mut chats: Vec<_> = model
        .chat_conversations()
        .filter(|chat| !hidden.contains(&chat.id))
        .filter(|chat| only.is_none_or(|id| chat.id == id))
        .collect();
    chats.sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.id.cmp(&b.id)));
    chats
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
        let first = found.hits.len();
        let mut superseded = HashSet::new();
        for part in model.chat_parts_of(&chat.id).into_iter().rev() {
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
            superseded.extend(messages.iter().filter_map(|m| m.replaces));
            for message in messages.iter().rev() {
                let Some(snippet) = snippet(&message.text, &needle) else {
                    continue;
                };
                if found.hits.len() >= MAX_HITS {
                    found.truncated = true;
                    break;
                }
                found.hits.push(ChatHit {
                    conversation_id: chat.id.clone(),
                    part_id: part.id.clone(),
                    seq: message.seq,
                    at: message.at.clone(),
                    from: message.from.clone(),
                    snippet,
                });
            }
        }
        let mut hits: Vec<ChatHit> = found.hits.split_off(first);
        hits.retain(|hit| !superseded.contains(&hit.seq));
        hits.sort_by(|a, b| b.at.cmp(&a.at).then(b.seq.cmp(&a.seq)));
        found.hits.append(&mut hits);
        if missed {
            found.unsearched.push(chat.id.clone());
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
        for part in model.chat_parts_of(&chat.id) {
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
/// with that folder. Nothing is left behind when any of it fails.
pub(crate) async fn export(
    reader: &Reader,
    model: &VaultModel,
    conversation_id: &str,
    dir: &Path,
    format: ExportFormat,
) -> Result<PathBuf, VaultError> {
    let Some(Item::ChatConversation(chat)) = model.get(conversation_id).map(|entry| &entry.item)
    else {
        return Err(VaultError::File("the conversation is gone".into()));
    };
    fs::create_dir_all(dir).map_err(io)?;
    let folder = free_name(dir, &safe_file_name(&chat.title));
    fs::create_dir(&folder).map_err(io)?;
    let parts = model.chat_parts_of(conversation_id);
    let outcome = write_export(reader, chat, &parts, &folder, format).await;
    if let Err(error) = outcome {
        let _ = fs::remove_dir_all(&folder);
        return Err(error);
    }
    Ok(folder)
}

async fn write_export(
    reader: &Reader,
    chat: &CoreChatConversation,
    parts: &[&CoreChatPart],
    folder: &Path,
    format: ExportFormat,
) -> Result<(), VaultError> {
    let mut messages = Vec::new();
    let mut files = HashMap::new();
    // Progress has no transfer to report against.
    let (quiet, _) = mpsc::unbounded_channel::<Internal>();
    for part in parts {
        let transcript = part.transcript.as_ref().ok_or_else(unreadable)?;
        messages.extend(reader.transcript(transcript).await?.iter().cloned());
        for media in &part.media {
            if files.contains_key(&media.file.id) {
                continue;
            }
            let reference = reference_of(&media.file).ok_or_else(unreadable)?;
            let path = download(
                reader.state.clone(),
                reader.pinned.clone(),
                reader.cache.clone(),
                folder.to_path_buf(),
                Uuid::nil(),
                &reference,
                &media.file.filename,
                DownloadTarget::Export {
                    dir: folder.join("media"),
                },
                &quiet,
            )
            .await?;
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
    let mut file = fs::File::create(folder.join(name)).map_err(io)?;
    file.write_all(render(chat, &chat_thread_order(messages), &files, format).as_bytes())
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
