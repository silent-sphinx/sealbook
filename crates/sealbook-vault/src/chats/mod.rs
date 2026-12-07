//! The message archive: importing other apps' exports, changing a conversation,
//! and reading it back.
//!
//! The rules (payloads, parsing, merging a later export, cutting into parts)
//! are core's. This is the file reading, the job that stores things, and the
//! cache. An import is a transfer: it is queued, resumed, retried and cancelled
//! like a drive upload, with `drive_retry` and `drive_cancel`, and reported as
//! [`crate::VaultEvent::Transfer`].

pub(crate) mod import;
pub(crate) mod read;
mod source;

use std::path::PathBuf;
use std::sync::Arc;

use sealbook_client::UploadedAttachment;
use sealbook_core::{
    chat_media_tree, chat_platform_value, default_chat_collection_id, CoreChatConversation,
    CoreChatConversationDraft, CoreChatMediaFolder, CoreChatMessage, CoreChatRow, CoreError,
    CoreNoteAttachment, PendingWrite,
};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::edits::Editor;
use crate::model::{Item, VaultModel};
use crate::transfers::{DrivePreview, TransferCommand};
use crate::{Reply, VaultError, VaultHandle};

pub use import::{ChatChoice, ImportRequest};
pub use read::{ChatHit, ChatSearch, ExportFormat};
pub use source::{read_export, ExportRead, ReadOptions};

/// Makes a small picture of an image, given its declared type and bytes. The
/// host supplies it, since only the host decodes images.
pub type Thumbnailer = Arc<dyn Fn(&str, &[u8]) -> Option<DrivePreview> + Send + Sync>;

pub(crate) enum ChatCommand {
    Thumbnailer(Thumbnailer),
    Import {
        request: Box<ImportRequest>,
        reply: oneshot::Sender<Result<Uuid, VaultError>>,
    },
    Transcript {
        entry: Box<CoreNoteAttachment>,
        reply: oneshot::Sender<Result<Arc<Vec<CoreChatMessage>>, VaultError>>,
    },
    Search {
        query: String,
        conversation: Option<String>,
        reply: oneshot::Sender<Result<ChatSearch, VaultError>>,
    },
    Prefetch {
        reply: oneshot::Sender<Result<u32, VaultError>>,
    },
    Export {
        conversation: String,
        dir: PathBuf,
        format: ExportFormat,
        reply: oneshot::Sender<Result<PathBuf, VaultError>>,
    },
}

impl ChatCommand {
    pub(crate) fn fail(self, error: VaultError) {
        match self {
            Self::Thumbnailer(_) => {}
            Self::Import { reply, .. } => drop(reply.send(Err(error))),
            Self::Transcript { reply, .. } => drop(reply.send(Err(error))),
            Self::Search { reply, .. } => drop(reply.send(Err(error))),
            Self::Prefetch { reply } => drop(reply.send(Err(error))),
            Self::Export { reply, .. } => drop(reply.send(Err(error))),
        }
    }
}

impl VaultHandle {
    fn chat<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> ChatCommand) -> Reply<T> {
        self.transfer(|reply| TransferCommand::Chat(command(reply)))
    }

    /// Sets how imports make thumbnails. Without one, pictures are stored
    /// without.
    pub fn set_thumbnailer(&self, thumbnailer: Thumbnailer) {
        let command = TransferCommand::Chat(ChatCommand::Thumbnailer(thumbnailer));
        let _ = self.commands.send(crate::Command::Transfer(command));
    }

    /// Queues an import and answers with the transfer's id once it is saved to
    /// resume. [`read_export`] gives what to put in the request.
    pub fn chat_import(&self, request: ImportRequest) -> Reply<Result<Uuid, VaultError>> {
        self.chat(|reply| ChatCommand::Import {
            request: Box::new(request),
            reply,
        })
    }

    /// The messages of a part, from its transcript entry.
    pub fn chat_transcript(
        &self,
        entry: CoreNoteAttachment,
    ) -> Reply<Result<Arc<Vec<CoreChatMessage>>, VaultError>> {
        self.chat(|reply| ChatCommand::Transcript {
            entry: Box::new(entry),
            reply,
        })
    }

    /// Finds `query` in message text. One conversation is searched in full,
    /// downloading as needed; all of them only as far as they are on this
    /// device.
    pub fn chat_search(
        &self,
        query: String,
        conversation: Option<String>,
    ) -> Reply<Result<ChatSearch, VaultError>> {
        self.chat(|reply| ChatCommand::Search {
            query,
            conversation,
            reply,
        })
    }

    /// Downloads every transcript, for a device that keeps its history.
    pub fn chat_prefetch(&self) -> Reply<Result<u32, VaultError>> {
        self.chat(|reply| ChatCommand::Prefetch { reply })
    }

    /// Writes a readable copy of a conversation, with its files, into a new
    /// folder in `dir`. An account export holds no stored files, so this is
    /// how a conversation is backed up.
    pub fn chat_export(
        &self,
        conversation: String,
        dir: PathBuf,
        format: ExportFormat,
    ) -> Reply<Result<PathBuf, VaultError>> {
        self.chat(|reply| ChatCommand::Export {
            conversation,
            dir,
            format,
            reply,
        })
    }
}

/// The stored blob an attachment entry names, or `None` when the entry does not
/// say enough to fetch it.
pub fn reference_of(entry: &CoreNoteAttachment) -> Option<UploadedAttachment> {
    Some(UploadedAttachment {
        attachment_id: entry.id.parse().ok()?,
        key_b64: entry.adk.clone(),
        content_hash_b64: entry.content_hash.clone(),
        chunk_size: entry.chunk_size,
        chunk_count: entry.chunk_count,
        byte_size: entry.byte_size,
    })
}

/// The conversation an export of this thread was archived as, if any.
pub fn matching<'a>(
    model: &'a VaultModel,
    format: &str,
    key: &str,
) -> Option<&'a CoreChatConversation> {
    let hidden = crate::trash::hidden(model);
    model
        .chat_conversations()
        .filter(|chat| !hidden.contains(&chat.id))
        .filter(|chat| chat.source.format == format && chat.source.key == key)
        .max_by(|a, b| a.last_at.cmp(&b.last_at))
}

/// The read-only folders Drive shows the archive's files in.
pub fn media_tree(model: &VaultModel) -> Vec<CoreChatMediaFolder> {
    let row = |id: &str| {
        model.get(id).map(|entry| CoreChatRow {
            id: entry.id.clone(),
            raw: entry.raw.clone(),
        })
    };
    let hidden = crate::trash::hidden(model);
    let conversations: Vec<_> = model
        .chat_conversations()
        .filter(|chat| !hidden.contains(&chat.id))
        .filter_map(|chat| row(&chat.id))
        .collect();
    let parts: Vec<_> = model
        .chat_parts()
        .filter_map(|part| row(&part.id))
        .collect();
    chat_media_tree(&conversations, &parts)
}

fn change(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    apply: impl FnOnce(&mut CoreChatConversationDraft),
) -> Result<Option<PendingWrite>, CoreError> {
    let Some(Item::ChatConversation(chat)) = model.get(id).map(|entry| &entry.item) else {
        return Ok(None);
    };
    let mut draft = chat.draft();
    apply(&mut draft);
    if draft == chat.draft() {
        return Ok(None);
    }
    Ok(Some(editor.chat_conversation(id, &draft)?))
}

pub fn rename(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    title: &str,
) -> Result<Option<PendingWrite>, CoreError> {
    change(editor, model, id, |draft| {
        if !title.trim().is_empty() {
            draft.title = title.trim().to_string();
        }
    })
}

pub fn set_color(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    color: Option<&str>,
) -> Result<Option<PendingWrite>, CoreError> {
    change(editor, model, id, |draft| {
        draft.color = color.map(str::to_string);
    })
}

/// Links a participant to a contact, or unlinks them with `None`.
pub fn link_participant(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    participant: &str,
    contact: Option<&str>,
) -> Result<Option<PendingWrite>, CoreError> {
    change(editor, model, id, |draft| {
        if let Some(person) = draft.participants.iter_mut().find(|p| p.id == participant) {
            person.contact_id = contact.map(str::to_string);
        }
    })
}

/// Says which participant is the account's owner, or that none is.
pub fn set_self(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    participant: Option<&str>,
) -> Result<Option<PendingWrite>, CoreError> {
    change(editor, model, id, |draft| {
        for person in &mut draft.participants {
            person.is_self = Some(person.id.as_str()) == participant;
        }
    })
}

/// Marks which app a thread is from, or with `None` goes back to what the
/// import format implies.
pub fn set_platform(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    platform: Option<&str>,
) -> Result<Option<PendingWrite>, CoreError> {
    change(editor, model, id, |draft| {
        draft.platform = platform.and_then(chat_platform_value);
    })
}

/// Files a conversation in a collection.
pub fn move_to_collection(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    collection: &str,
) -> Result<Option<PendingWrite>, CoreError> {
    // A collection trashed or deleted since it was picked would hide the thread.
    // The default one is always there, stored or not.
    let stored = matches!(
        model.get(collection).map(|entry| &entry.item),
        Some(Item::ChatCollection(_))
    );
    if collection != default_chat_collection_id()
        && (!stored || crate::trash::hidden(model).contains(collection))
    {
        return Ok(None);
    }
    change(editor, model, id, |draft| {
        draft.collection_id = collection.to_string();
    })
}

/// Calls a participant something else. The exported name stays underneath, so a
/// later import still finds them; a blank name goes back to it. A thread titled
/// after them is retitled with them.
pub fn rename_participant(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    participant: &str,
    name: &str,
) -> Result<Option<PendingWrite>, CoreError> {
    let name = name.trim();
    change(editor, model, id, |draft| {
        let Some(person) = draft.participants.iter_mut().find(|p| p.id == participant) else {
            return;
        };
        let before = person.shown_name().to_string();
        person.alias = (!name.is_empty() && name != person.name).then(|| name.to_string());
        if draft.title == before {
            draft.title = person.shown_name().to_string();
        }
    })
}
