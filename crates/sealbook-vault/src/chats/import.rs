//! The import job: stores an export's files and transcripts, then the objects
//! that name them.
//!
//! Each part is written as soon as its files are stored, so the server's sweep
//! never finds them unnamed, and the conversation is written last, so a new one
//! does not show until it is whole.
//!
//! Ids are derived from the job's, and the file is read the same way every
//! time, so a job cut short carries on past the parts it already wrote and
//! needs to remember almost nothing.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

use sealbook_client::{ChunkSource, LocalState, SealbookClient, UploadedAttachment};
use sealbook_core::{
    chat_import_merge, chat_split_parts, chat_transcript_write, CoreChatConversationDraft,
    CoreChatMedia, CoreChatMessage, CoreChatMessageKind, CoreChatPartDraft, CoreChatParticipant,
    CoreChatSource, CoreError, CoreImportedChat, PendingWrite,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::read::Reader;
use super::source::{self, Found, Media, ReadOptions, ZipStream};
use super::Thumbnailer;
use crate::model::{Item, VaultModel};
use crate::transfers::{
    attachment_entry, build_client, current_model, modified_of, FileSource, Internal, TransferState,
};
use crate::{Command, EditContext, VaultError};

/// Larger pictures are stored without a thumbnail, since making one means
/// holding the whole file.
const MAX_THUMBNAILED: u64 = 32 * 1024 * 1024;
/// The sweep takes unnamed files after two days, so a file stored longer ago
/// than this without a part naming it is stored again.
const INLINE_FRESH_SECS: i64 = 24 * 60 * 60;

/// What to import, as the person settled it in review.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImportRequest {
    pub path: PathBuf,
    pub options: ReadOptions,
    /// The zone that times without an offset are in, for new conversations.
    pub time_zone: Option<String>,
    pub chats: Vec<ChatChoice>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChatChoice {
    /// [`CoreImportedChat::key`] of the conversation in the export.
    pub key: String,
    /// The export's own title when `None`.
    pub title: Option<String>,
    /// An archived conversation to add the new messages to.
    pub into: Option<String>,
    /// The participant of the export who is the person importing it.
    pub own: Option<String>,
    /// Participant ids of the export paired with contact ids.
    pub contacts: Vec<(String, String)>,
}

/// What an import needs to carry on after a restart.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ImportRecord {
    pub id: Uuid,
    pub request: ImportRequest,
    pub name: String,
    pub size: u64,
    modified: (u64, u32),
    /// Marks the conversations this job has finished.
    stamp: String,
    /// Uploads under way, released if the job is cut short.
    pub reserved: Vec<Uuid>,
    /// Files of an SMS backup already stored, which are not read again.
    pub inline: HashMap<String, StoredMedia>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredMedia {
    media: CoreChatMedia,
    stored_at: i64,
}

/// The files whose size and time say whether the export is still the same.
fn main_files(path: &Path) -> Result<Vec<PathBuf>, VaultError> {
    if path.is_dir() {
        let result = path.join("result.json");
        if result.is_file() {
            return Ok(vec![result]);
        }
        let chats = source::csv_chats_in(path)?;
        if !chats.is_empty() {
            return Ok(chats.into_iter().map(|(_, file)| file).collect());
        }
    }
    Ok(vec![path.to_path_buf()])
}

/// The size of the export and when any of it last changed.
fn file_stamp(path: &Path) -> Result<(u64, (u64, u32)), VaultError> {
    let (mut size, mut modified) = (0, (0, 0));
    for file in main_files(path)? {
        let meta = std::fs::metadata(file)
            .map_err(|error| VaultError::File(format!("the export cannot be read: {error}")))?;
        size += meta.len();
        modified = modified_of(&meta).max(modified);
    }
    Ok((size, modified))
}

impl ImportRecord {
    pub fn new(request: ImportRequest) -> Result<Self, VaultError> {
        if request.chats.is_empty() {
            return Err(VaultError::File("no conversation was chosen".into()));
        }
        let mut targets = HashSet::new();
        if !request
            .chats
            .iter()
            .filter_map(|chat| chat.into.as_ref())
            .all(|id| targets.insert(id))
        {
            return Err(VaultError::File(
                "two chats cannot be added to the same conversation at once".into(),
            ));
        }
        let (size, modified) = file_stamp(&request.path)?;
        let name = request
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "messages".into());
        Ok(Self {
            id: Uuid::new_v4(),
            request,
            name,
            size,
            modified,
            stamp: jiff::Timestamp::now()
                .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string(),
            reserved: Vec::new(),
            inline: HashMap::new(),
        })
    }

    fn target(&self, chat: usize) -> String {
        match &self.request.chats[chat].into {
            Some(id) => id.clone(),
            None => Uuid::new_v5(&self.id, chat.to_string().as_bytes()).to_string(),
        }
    }

    fn part_id(&self, chat: usize, part: usize) -> String {
        Uuid::new_v5(&self.id, format!("{chat}/{part}").as_bytes()).to_string()
    }

    fn done(&self, model: &VaultModel, chat: usize) -> bool {
        matches!(
            model.get(&self.target(chat)).map(|entry| &entry.item),
            Some(Item::ChatConversation(found)) if found.source.imported_at.contains(&self.stamp)
        )
    }

    /// The parts of a conversation that this job wrote.
    fn own_parts(&self, model: &VaultModel, chat: usize) -> HashSet<String> {
        let parts = model.chat_parts_of(&self.target(chat));
        let possible: HashSet<String> = (0..parts.len() + 64)
            .map(|part| self.part_id(chat, part))
            .collect();
        parts
            .into_iter()
            .filter(|part| possible.contains(&part.id))
            .map(|part| part.id.clone())
            .collect()
    }
}

pub(crate) struct Context {
    pub state: LocalState,
    pub pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    pub vault: mpsc::WeakUnboundedSender<Command>,
    pub internal: mpsc::UnboundedSender<Internal>,
    pub reader: Reader,
    pub thumbnailer: Option<Thumbnailer>,
}

pub(super) async fn edit(
    vault: &mpsc::WeakUnboundedSender<Command>,
    build: impl FnOnce(&EditContext<'_>) -> Result<Vec<PendingWrite>, CoreError> + Send + 'static,
) -> Result<(), VaultError> {
    let vault = vault.upgrade().ok_or(VaultError::Gone)?;
    let (reply, written) = oneshot::channel();
    vault
        .send(Command::Edit {
            build: Box::new(build),
            reply,
        })
        .map_err(|_| VaultError::Gone)?;
    written.await.map_err(|_| VaultError::Gone)??;
    Ok(())
}

/// One conversation worked out: what to append, and where.
struct ChatPlan {
    chat: usize,
    target: String,
    format: String,
    key: String,
    title: String,
    participants: Vec<CoreChatParticipant>,
    messages: Vec<CoreChatMessage>,
    /// Message ranges, one per part.
    parts: Vec<std::ops::Range<usize>>,
    first_index: u32,
}

fn with_choices(mut incoming: CoreImportedChat, choice: &ChatChoice) -> CoreImportedChat {
    for person in &mut incoming.participants {
        if let Some(own) = &choice.own {
            person.is_self = &person.id == own;
        }
        if let Some((_, contact)) = choice.contacts.iter().find(|(id, _)| *id == person.id) {
            person.contact_id = Some(contact.clone());
        }
    }
    incoming
}

async fn plan_chat(
    context: &Context,
    record: &ImportRecord,
    model: &VaultModel,
    chat: usize,
    incoming: CoreImportedChat,
    media: &Media,
) -> Result<ChatPlan, VaultError> {
    let choice = &record.request.chats[chat];
    let target = record.target(chat);
    let existing = match &choice.into {
        None => None,
        Some(id) => match model.get(id).map(|entry| &entry.item) {
            Some(Item::ChatConversation(found)) if !crate::trash::hidden(model).contains(id) => {
                // Formats write times differently, so messages would not match.
                if found.source.format != incoming.format {
                    return Err(VaultError::File(
                        "that conversation came from a different kind of export".into(),
                    ));
                }
                Some(found)
            }
            _ => {
                return Err(VaultError::File(
                    "the conversation to add to is gone".into(),
                ))
            }
        },
    };
    let own = record.own_parts(model, chat);
    let before: Vec<_> = model
        .chat_parts_of(&target)
        .into_iter()
        .filter(|part| !own.contains(&part.id))
        .collect();
    let mut archived = Vec::new();
    for part in &before {
        let transcript = part.transcript.as_ref().ok_or_else(|| {
            VaultError::File("the archived messages cannot be read on this device".into())
        })?;
        archived.extend(context.reader.transcript(transcript).await?.iter().cloned());
    }
    let first_index = before.iter().map(|part| part.index + 1).max().unwrap_or(0);

    let mut incoming = with_choices(incoming, choice);
    // A file the export only mentions must not count as one to add to an
    // archived message. The message stays marked as having had one.
    for message in &mut incoming.messages {
        message.media.retain(|name| media.holds(name));
    }
    let (format, key) = (incoming.format.clone(), incoming.key.clone());
    let title = choice
        .title
        .clone()
        .filter(|title| !title.trim().is_empty())
        .unwrap_or_else(|| incoming.title.clone());
    let participants = existing.map_or(&[][..], |found| &found.participants);
    let merge = chat_import_merge(participants, &archived, incoming);
    let mut parts = Vec::new();
    let mut start = 0;
    for size in chat_split_parts(&merge.messages) {
        parts.push(start..start + size as usize);
        start += size as usize;
    }
    Ok(ChatPlan {
        chat,
        target,
        format,
        key,
        title,
        participants: merge.participants,
        messages: merge.messages,
        parts,
        first_index,
    })
}

fn mime_of(name: &str) -> &'static str {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "3gp" => "video/3gpp",
        "opus" | "ogg" => "audio/ogg",
        "m4a" => "audio/mp4",
        "mp3" => "audio/mpeg",
        "aac" => "audio/aac",
        "amr" => "audio/amr",
        "pdf" => "application/pdf",
        "vcf" => "text/vcard",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

enum Bytes {
    File(FileSource),
    Zip(ZipStream),
    Memory(Vec<u8>),
}

impl ChunkSource for Bytes {
    async fn read(&mut self, start: u64, end: u64) -> io::Result<Vec<u8>> {
        match self {
            Self::File(file) => file.read(start, end).await,
            Self::Zip(zip) => zip.range(start, end).await,
            Self::Memory(bytes) => {
                let end = (end as usize).min(bytes.len());
                Ok(bytes[(start as usize).min(end)..end].to_vec())
            }
        }
    }
}

/// Stores one file, with a thumbnail when the host can make one.
async fn store_media(
    context: &Context,
    id: Uuid,
    client: &mut SealbookClient,
    name: &str,
    mime_type: &str,
    size: u64,
    mut bytes: Bytes,
) -> Result<CoreChatMedia, VaultError> {
    let mut thumbnail = None;
    if let Some(make) = &context.thumbnailer {
        if mime_type.starts_with("image/") && size <= MAX_THUMBNAILED {
            let whole = bytes
                .read(0, size)
                .await
                .map_err(|error| VaultError::File(error.to_string()))?;
            let (make, mime) = (make.clone(), mime_type.to_string());
            let (whole, made) = tokio::task::spawn_blocking(move || {
                let made = make(&mime, &whole);
                (whole, made)
            })
            .await
            .map_err(|error| VaultError::File(error.to_string()))?;
            thumbnail = made;
            bytes = Bytes::Memory(whole);
        }
    }
    let file = upload(context, id, client, size, &mut bytes).await?;
    let preview = match thumbnail {
        Some(thumbnail) => {
            let stored = client.upload_attachment(&thumbnail.bytes).await?;
            Some(attachment_entry(
                &stored,
                name,
                &thumbnail.mime_type,
                Some((thumbnail.width, thumbnail.height)),
            ))
        }
        None => None,
    };
    Ok(CoreChatMedia {
        file: attachment_entry(&file, name, mime_type, None),
        preview,
    })
}

async fn upload(
    context: &Context,
    id: Uuid,
    client: &mut SealbookClient,
    size: u64,
    bytes: &mut Bytes,
) -> Result<UploadedAttachment, VaultError> {
    let plan = sealbook_core::file_attachment_plan(size)?;
    let reserved = |attachment, held| {
        let _ = context.internal.send(Internal::Reserved {
            id,
            attachment,
            held,
        });
    };
    reserved(plan.attachment_id, true);
    let outcome = client.upload_file(&plan, bytes, |_| {}).await;
    if outcome.is_err() {
        let _ = client.release_attachment(plan.attachment_id).await;
    }
    reserved(plan.attachment_id, false);
    Ok(outcome?)
}

/// The name a stored file takes. An SMS backup numbers its parts to tell them
/// apart, which is not part of the name.
fn shown_name(media: &Media, name: &str) -> String {
    let name = match media {
        Media::Sms { .. } => name.split_once('-').map_or(name, |(_, rest)| rest),
        _ => name,
    };
    name.rsplit('/').next().unwrap_or(name).to_string()
}

struct Progress<'a> {
    id: Uuid,
    done: u32,
    total: u32,
    internal: &'a mpsc::UnboundedSender<Internal>,
}

impl Progress<'_> {
    fn add(&mut self, units: usize) {
        self.done = self.done.saturating_add(units as u32).min(self.total);
        let _ = self.internal.send(Internal::Progress {
            id: self.id,
            done: self.done,
            total: self.total,
        });
    }
}

/// A part's worth of work, counted as its messages and the files they name.
fn units(messages: &[CoreChatMessage]) -> usize {
    messages.len() + messages.iter().map(|m| m.media.len()).sum::<usize>()
}

pub(crate) async fn run(
    context: Context,
    record: ImportRecord,
) -> Result<TransferState, VaultError> {
    if file_stamp(&record.request.path)? != (record.size, record.modified) {
        return Err(VaultError::File(
            "the export changed after it was chosen".into(),
        ));
    }
    let (path, options) = (record.request.path.clone(), record.request.options.clone());
    let mut export = tokio::task::spawn_blocking(move || source::open(&path, &options))
        .await
        .map_err(|error| VaultError::File(error.to_string()))??;

    let mut client = build_client(context.state.clone(), context.pinned.clone()).await?;
    for left in &record.reserved {
        let _ = client.release_attachment(*left).await;
        let _ = context.internal.send(Internal::Reserved {
            id: record.id,
            attachment: *left,
            held: false,
        });
    }

    let model = current_model(&context.vault).await?;
    let mut plans = Vec::new();
    for (chat, choice) in record.request.chats.iter().enumerate() {
        if record.done(&model, chat) {
            continue;
        }
        let at = export
            .import
            .chats
            .iter()
            .position(|found| found.key == choice.key)
            .ok_or_else(|| VaultError::File("the export no longer holds that chat".into()))?;
        let incoming = export.import.chats.swap_remove(at);
        let plan = plan_chat(&context, &record, &model, chat, incoming, &export.media).await?;
        if !plan.messages.is_empty() {
            plans.push(plan);
        }
    }
    if plans.is_empty() {
        let finished = (0..record.request.chats.len()).any(|chat| record.done(&model, chat));
        return Ok(if finished {
            TransferState::Done
        } else {
            TransferState::Skipped
        });
    }

    let mut progress = Progress {
        id: record.id,
        done: 0,
        total: plans
            .iter()
            .map(|plan| units(&plan.messages))
            .sum::<usize>() as u32,
        internal: &context.internal,
    };
    progress.add(0);

    let mut stored: HashMap<String, CoreChatMedia> = HashMap::new();
    if let Media::Sms { parts } = &export.media {
        let now = jiff::Timestamp::now().as_second();
        for (name, held) in &record.inline {
            if now - held.stored_at < INLINE_FRESH_SECS {
                stored.insert(name.clone(), held.media.clone());
            }
        }
        // Inline files come in the backup's order, not the conversations', so
        // they are all stored first, in one pass.
        let mut wanted = HashSet::new();
        for plan in &plans {
            for (index, range) in plan.parts.iter().enumerate() {
                if model.get(&record.part_id(plan.chat, index)).is_none() {
                    wanted.extend(
                        plan.messages[range.clone()]
                            .iter()
                            .flat_map(|message| &message.media)
                            .filter(|name| !stored.contains_key(*name))
                            .cloned(),
                    );
                }
            }
        }
        if !wanted.is_empty() {
            let mut inline = source::sms_media(record.request.path.clone(), wanted);
            while let Some(next) = inline.recv().await {
                let (name, bytes) = next?;
                let Some((mime, _)) = parts.get(&name) else {
                    continue;
                };
                if bytes.is_empty() {
                    continue;
                }
                let media = store_media(
                    &context,
                    record.id,
                    &mut client,
                    &shown_name(&export.media, &name),
                    mime,
                    bytes.len() as u64,
                    Bytes::Memory(bytes),
                )
                .await?;
                let _ = context.internal.send(Internal::Inline {
                    id: record.id,
                    name: name.clone(),
                    media: Box::new(StoredMedia {
                        media: media.clone(),
                        stored_at: jiff::Timestamp::now().as_second(),
                    }),
                });
                stored.insert(name, media);
            }
        }
    }

    for mut plan in plans {
        for (index, range) in plan.parts.clone().into_iter().enumerate() {
            let part_id = record.part_id(plan.chat, index);
            if current_model(&context.vault).await?.get(&part_id).is_some() {
                progress.add(units(&plan.messages[range]));
                continue;
            }
            let mut media: Vec<CoreChatMedia> = Vec::new();
            for message in &mut plan.messages[range.clone()] {
                let names = std::mem::take(&mut message.media);
                for name in &names {
                    if !stored.contains_key(name) {
                        if let Some(found) = export.media.find(name) {
                            let (size, bytes) = match found {
                                Found::File { path, size } => {
                                    (size, Bytes::File(FileSource::open(&path)?))
                                }
                                Found::Zip { path, entry, size } => {
                                    (size, Bytes::Zip(ZipStream::new(path, entry, size)))
                                }
                            };
                            let shown = shown_name(&export.media, name);
                            let kept = store_media(
                                &context,
                                record.id,
                                &mut client,
                                &shown,
                                mime_of(&shown),
                                size,
                                bytes,
                            )
                            .await?;
                            stored.insert(name.clone(), kept);
                        }
                    }
                    // A file the export does not hold leaves the message
                    // without it, still marked as having had one.
                    if let Some(kept) = stored.get(name) {
                        message.media.push(kept.file.id.clone());
                        if !media.iter().any(|other| other.file.id == kept.file.id) {
                            media.push(kept.clone());
                        }
                    }
                }
                progress.add(names.len());
            }
            let messages = &plan.messages[range.clone()];
            let text = chat_transcript_write(messages).into_bytes();
            let size = text.len() as u64;
            let transcript = upload(
                &context,
                record.id,
                &mut client,
                size,
                &mut Bytes::Memory(text),
            )
            .await?;
            let draft = CoreChatPartDraft {
                conversation_id: plan.target.clone(),
                index: plan.first_index + index as u32,
                first_at: messages.iter().map(|m| &m.at).min().cloned(),
                last_at: messages.iter().map(|m| &m.at).max().cloned(),
                message_count: messages.len() as u32,
                transcript: attachment_entry(
                    &transcript,
                    "transcript.json",
                    "application/json",
                    None,
                ),
                media,
            };
            edit(&context.vault, move |ctx| {
                Ok(vec![ctx.editor.chat_part(&part_id, &draft)?])
            })
            .await?;
            progress.add(messages.len());
        }
        finish_chat(&context, &record, plan).await?;
    }
    Ok(TransferState::Done)
}

/// Writes the conversation that names the parts, keeping whatever was changed
/// about it while the files were going up.
async fn finish_chat(
    context: &Context,
    record: &ImportRecord,
    plan: ChatPlan,
) -> Result<(), VaultError> {
    let appending = record.request.chats[plan.chat].into.is_some();
    let part_ids: Vec<String> = (0..plan.parts.len())
        .map(|part| record.part_id(plan.chat, part))
        .collect();
    let stamp = record.stamp.clone();
    let time_zone = record.request.time_zone.clone();
    edit(&context.vault, move |ctx| {
        let mut draft = match ctx.model.get(&plan.target).map(|entry| &entry.item) {
            Some(Item::ChatConversation(found)) => found.draft(),
            _ if appending => {
                return Err(CoreError::Malformed {
                    detail: "the conversation to add to is gone".into(),
                })
            }
            _ => CoreChatConversationDraft {
                title: plan.title.clone(),
                source: CoreChatSource {
                    format: plan.format.clone(),
                    key: plan.key.clone(),
                    imported_at: Vec::new(),
                },
                time_zone,
                ..Default::default()
            },
        };
        // Only one participant is the account's owner, and an earlier answer
        // stands.
        let answered = draft.participants.iter().any(|p| p.is_self);
        for person in &plan.participants {
            let own = person.is_self && !answered;
            match draft.participants.iter_mut().find(|p| p.id == person.id) {
                Some(current) => {
                    if current.contact_id.is_none() {
                        current.contact_id = person.contact_id.clone();
                    }
                    current.is_self |= own;
                }
                None => draft.participants.push(CoreChatParticipant {
                    is_self: own,
                    ..person.clone()
                }),
            }
        }
        draft.source.imported_at.push(stamp);
        // The chat may have been renamed in its app, and the next export should
        // find this conversation by itself.
        draft.source.key = plan.key.clone();
        let added = plan
            .messages
            .iter()
            .filter(|m| m.replaces.is_none())
            .count();
        draft.message_count = draft.message_count.saturating_add(added as u32);
        let files: usize = part_ids
            .iter()
            .filter_map(|id| match ctx.model.get(id).map(|entry| &entry.item) {
                Some(Item::ChatPart(part)) => Some(part.media.len()),
                _ => None,
            })
            .sum();
        draft.media_count = draft.media_count.saturating_add(files as u32);
        let times = || plan.messages.iter().map(|m| &m.at);
        draft.first_at = draft
            .first_at
            .take()
            .into_iter()
            .chain(times().cloned())
            .min();
        let before = draft.last_at.take();
        // Older history leaves the list's preview as it was.
        if let Some(last) = plan
            .messages
            .iter()
            .filter(|m| m.kind != CoreChatMessageKind::System)
            .max_by(|a, b| a.at.cmp(&b.at))
            .filter(|m| before.as_ref().is_none_or(|end| &m.at >= end))
        {
            draft.last_preview = Some(last.text.clone());
        }
        draft.last_at = before.into_iter().chain(times().cloned()).max();
        Ok(vec![ctx.editor.chat_conversation(&plan.target, &draft)?])
    })
    .await
}

/// Takes back what a cancelled import wrote for conversations it did not
/// finish. The files are left to the server's sweep.
pub(crate) async fn abandon(
    vault: &mpsc::WeakUnboundedSender<Command>,
    record: &ImportRecord,
) -> Result<(), VaultError> {
    let model = current_model(vault).await?;
    let ids: Vec<String> = (0..record.request.chats.len())
        .filter(|chat| !record.done(&model, *chat))
        .flat_map(|chat| record.own_parts(&model, chat))
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    edit(vault, move |ctx| {
        Ok(ids
            .iter()
            .filter_map(|id| Some(ctx.editor.delete(id, &ctx.model.get(id)?.content_type)))
            .collect())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_to_any_chat_in_a_folder_changes_its_stamp() {
        let root = tempfile::tempdir().unwrap();
        for chat in ["Anna", "Bo"] {
            std::fs::create_dir(root.path().join(chat)).unwrap();
            std::fs::write(root.path().join(chat).join("messages.csv"), "Time,Text\n").unwrap();
        }
        let before = file_stamp(root.path()).unwrap();
        assert_eq!(file_stamp(root.path()).unwrap(), before);
        std::fs::write(root.path().join("Bo/messages.csv"), "Time,Text\nlonger\n").unwrap();
        assert_ne!(file_stamp(root.path()).unwrap(), before);
    }
}
