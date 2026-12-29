//! Deleting messages from the archive.
//!
//! A part's messages are one sealed file, so deleting from it stores the rest as
//! a new file, points the part at that, and then deletes the old one along with
//! the media nothing names any more. In that order, a failure at any step leaves
//! a file for the daily sweep and never a part naming one that is gone.

use std::collections::{BTreeMap, HashMap, HashSet};

use sealbook_client::{SealbookClient, UploadedAttachment};
use sealbook_core::{
    attachment_references, chat_part_without, chat_thread_order, chat_transcript_write,
    CoreChatMessage, CoreChatMessageKind, CoreError, CoreNoteAttachment,
};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::import::edit;
use super::read::{unreadable, Reader};
use super::{change, thread};
use crate::model::Item;
use crate::transfers::{attachment_entry, build_client, current_model};
use crate::{AccountRequest, Command, VaultError};

/// One part with messages taken out of it.
struct PartEdit {
    id: String,
    /// The transcript the messages were read from.
    from: String,
    kept: Vec<CoreChatMessage>,
    /// Its media files that no message left in it refers to.
    dropped: HashSet<String>,
}

/// What a conversation says about its messages, once some are gone.
#[derive(Default)]
struct Summary {
    messages: u32,
    files: u32,
    left: Vec<CoreChatMessage>,
}

/// Deletes what the thread of `conversation` shows as `picked`. Answers with
/// whether every file that nothing uses any more is gone from the server too;
/// if not, the daily sweep takes the rest.
pub(crate) async fn run(
    reader: &Reader,
    vault: &mpsc::WeakUnboundedSender<Command>,
    conversation: &str,
    picked: &HashSet<u64>,
    importing: &HashSet<String>,
) -> Result<bool, VaultError> {
    let model = current_model(vault).await?;
    let Some(thread) = thread(&model, conversation) else {
        return Err(VaultError::File("the conversation is gone".into()));
    };
    // An import cut short finds its place by what the archive held when it began.
    if thread
        .sources
        .iter()
        .any(|chat| importing.contains(&chat.id))
    {
        return Err(VaultError::File(
            "an import into this conversation has not finished: let it finish or cancel it first"
                .into(),
        ));
    }

    let mut read = Vec::new();
    let mut messages = Vec::new();
    for part in &thread.parts {
        let transcript = part.transcript.as_ref().ok_or_else(unreadable)?;
        let stored = reader.transcript(transcript).await?;
        let shown = thread.adopt(part, &stored);
        let seqs: Vec<u64> = shown.iter().map(|message| message.seq).collect();
        messages.extend(shown);
        read.push((part, transcript, stored, seqs));
    }
    let going = thread.deleted_with(&messages, picked);
    if going.is_empty() {
        return Ok(true);
    }

    let mut parts = Vec::new();
    let mut summaries: BTreeMap<String, Summary> = BTreeMap::new();
    let mut gone: HashSet<String> = HashSet::new();
    for (part, transcript, stored, seqs) in read {
        let summary = summaries.entry(part.conversation_id.clone()).or_default();
        let mut lost: HashSet<&String> = HashSet::new();
        let kept: Vec<CoreChatMessage> = stored
            .iter()
            .zip(seqs)
            .map(|(message, seq)| {
                if !going.contains(&seq) {
                    return message.clone();
                }
                lost.extend(&message.media);
                summary.messages += u32::from(message.replaces.is_none());
                message.removed()
            })
            .collect();
        for message in &kept {
            for id in &message.media {
                lost.remove(id);
            }
        }
        if kept != **stored {
            let dropped: HashSet<String> = lost.into_iter().cloned().collect();
            for media in &part.media {
                if dropped.contains(&media.file.id) {
                    summary.files += 1;
                    gone.insert(media.file.id.clone());
                    gone.extend(media.preview.iter().map(|preview| preview.id.clone()));
                }
            }
            gone.insert(transcript.id.clone());
            parts.push(PartEdit {
                id: part.id.clone(),
                from: transcript.id.clone(),
                kept: kept.clone(),
                dropped,
            });
        }
        summary.left.extend(kept);
    }
    summaries.retain(|_, summary| summary.messages > 0 || summary.files > 0);

    let mut client = build_client(reader.state.clone(), reader.pinned.clone()).await?;
    let mut stored = HashMap::new();
    let written = async {
        for part in &parts {
            let uploaded = store(&mut client, &part.kept).await?;
            let entry = attachment_entry(&uploaded, "transcript.json", "application/json", None);
            stored.insert(part.id.clone(), entry.clone());
            // Read back before the only other copy goes, which also keeps it on
            // this device.
            if *reader.transcript(&entry).await? != part.kept {
                return Err(unreadable());
            }
        }
        write(vault, parts, stored.clone(), summaries).await
    }
    .await;
    if let Err(error) = written {
        for entry in stored.values() {
            if let Ok(id) = entry.id.parse() {
                let _ = client.release_attachment(id).await;
            }
        }
        return Err(error);
    }

    let gone: Vec<Uuid> = gone.iter().filter_map(|id| id.parse().ok()).collect();
    forget(reader, vault, &gone).await?;
    Ok(delete_unused(vault, &client, gone).await)
}

async fn store(
    client: &mut SealbookClient,
    messages: &[CoreChatMessage],
) -> Result<UploadedAttachment, VaultError> {
    let text = chat_transcript_write(messages).into_bytes();
    let plan = sealbook_core::file_attachment_plan(text.len() as u64)?;
    let outcome = client
        .upload_file(&plan, &mut text.as_slice(), |_| {})
        .await;
    if outcome.is_err() {
        let _ = client.release_attachment(plan.attachment_id).await;
    }
    Ok(outcome?)
}

/// Points the parts at their new transcripts and brings the conversations'
/// counts, dates and preview in line, all or nothing.
async fn write(
    vault: &mpsc::WeakUnboundedSender<Command>,
    parts: Vec<PartEdit>,
    stored: HashMap<String, CoreNoteAttachment>,
    summaries: BTreeMap<String, Summary>,
) -> Result<(), VaultError> {
    edit(vault, move |ctx| {
        let mut writes = Vec::new();
        for part in &parts {
            let current = match ctx.model.get(&part.id).map(|entry| &entry.item) {
                Some(Item::ChatPart(current)) => current,
                _ => return Err(changed()),
            };
            if current.transcript.as_ref().map(|entry| &entry.id) != Some(&part.from) {
                return Err(changed());
            }
            let shown = part.kept.iter().filter(|message| !message.removed).count();
            let payload = chat_part_without(
                &current.raw,
                &stored[&part.id],
                shown as u32,
                &part.dropped,
                ctx.now,
            )?;
            writes.push(ctx.editor.put(
                &part.id,
                sealbook_protocol::CHAT_PART_CONTENT_TYPE,
                payload,
            ));
        }
        for (id, summary) in summaries {
            let left: Vec<CoreChatMessage> = chat_thread_order(summary.left)
                .into_iter()
                .filter(|message| !message.removed)
                .collect();
            writes.extend(change(&ctx.editor, ctx.model, &id, |draft| {
                draft.message_count = draft.message_count.saturating_sub(summary.messages);
                draft.media_count = draft.media_count.saturating_sub(summary.files);
                draft.first_at = left.first().map(|message| message.at.clone());
                draft.last_at = left.last().map(|message| message.at.clone());
                draft.last_preview = left
                    .iter()
                    .rfind(|message| message.kind != CoreChatMessageKind::System)
                    .map(|message| message.text.clone());
            })?);
        }
        Ok(writes)
    })
    .await
}

fn changed() -> CoreError {
    CoreError::Malformed {
        detail: "the conversation changed meanwhile, so nothing was deleted: try again".into(),
    }
}

/// Drops this device's own copies of `gone`, apart from what is still in use.
async fn forget(
    reader: &Reader,
    vault: &mpsc::WeakUnboundedSender<Command>,
    gone: &[Uuid],
) -> Result<(), VaultError> {
    let model = current_model(vault).await?;
    let used: HashSet<Uuid> = model
        .entries()
        .flat_map(|entry| attachment_references(&entry.content_type, &entry.raw).ids)
        .collect();
    for id in gone.iter().filter(|id| !used.contains(id)) {
        reader.held.borrow_mut().retain(|(held, _)| held != id);
        reader.cache.remove_all(*id);
    }
    Ok(())
}

/// Deletes from the server whichever of `gone` nothing in the account names:
/// Copy to Drive, for one, makes a second record over the same stored file.
async fn delete_unused(
    vault: &mpsc::WeakUnboundedSender<Command>,
    client: &SealbookClient,
    gone: Vec<Uuid>,
) -> bool {
    let Some(vault) = vault.upgrade() else {
        return false;
    };
    let (reply, unused) = oneshot::channel();
    let request = AccountRequest::UnusedAttachments { ids: gone, reply };
    if vault.send(Command::Account(request)).is_err() {
        return false;
    }
    drop(vault);
    let Ok(Ok(unused)) = unused.await else {
        return false;
    };
    let mut all = true;
    for id in unused {
        all &= client.release_attachment(id).await.is_ok();
    }
    all
}
