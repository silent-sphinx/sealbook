//! Putting items in the trash, restoring them, and deleting them for good.
//!
//! Core owns the rules (what a trashed parent hides, what comes back with an
//! item, what a purge takes with it); this reads them off the model and returns
//! the writes the outbox queues.

use std::collections::HashSet;

use sealbook_core::{
    trash_expired, trash_hidden, trash_node, trash_purge_plan, trash_restore_plan,
    trash_restore_write, trash_roots, trash_write, CoreContactDraft, CoreError, CorePayloadKind,
    PendingWrite, TrashNode, TrashRoot,
};

use crate::edits::Editor;
use crate::model::{Entry, Item, VaultModel};

/// The nodes for every item of a kind the trash holds.
pub fn nodes(model: &VaultModel) -> Vec<TrashNode> {
    model.entries().filter_map(entry_node).collect()
}

/// The node for an entry, read off the record the model already parsed.
fn entry_node(entry: &Entry) -> Option<TrashNode> {
    let merged_into = match &entry.item {
        Item::ChatConversation(chat) => chat.merged_into.clone(),
        _ => None,
    };
    let (parent_id, container_id, trashed_at) = match &entry.item {
        Item::Contact(contact) => (
            None,
            Some(contact.address_book_id.clone()),
            contact.trashed_at.clone(),
        ),
        Item::AddressBook(book) => (None, None, book.trashed_at.clone()),
        Item::Calendar(calendar) => (None, None, calendar.trashed_at.clone()),
        Item::Event(event) => (None, event.calendar_id.clone(), event.trashed_at.clone()),
        Item::Notebook(notebook) => (
            notebook.parent_id.clone(),
            None,
            notebook.trashed_at.clone(),
        ),
        Item::Note(note) => (
            note.parent_id.clone(),
            Some(note.notebook_id.clone()),
            note.trashed_at.clone(),
        ),
        Item::TaskList(list) => (list.parent_id.clone(), None, list.trashed_at.clone()),
        Item::Task(task) => (
            task.parent_id.clone(),
            Some(task.task_list_id.clone()),
            task.trashed_at.clone(),
        ),
        Item::BookmarkCollection(collection) => (
            collection.parent_id.clone(),
            None,
            collection.trashed_at.clone(),
        ),
        Item::Bookmark(bookmark) => (
            None,
            Some(bookmark.collection_id.clone()),
            bookmark.trashed_at.clone(),
        ),
        Item::DriveFolder(folder) => (folder.parent_id.clone(), None, folder.trashed_at.clone()),
        Item::DriveFile(file) => (None, Some(file.folder_id.clone()), file.trashed_at.clone()),
        Item::ChatConversation(chat) => (
            Some(chat.collection_id.clone()),
            None,
            chat.trashed_at.clone(),
        ),
        Item::ChatCollection(collection) => (
            collection.parent_id.clone(),
            None,
            collection.trashed_at.clone(),
        ),
        Item::ChatPart(part) => (
            None,
            Some(part.conversation_id.clone()),
            part.trashed_at.clone(),
        ),
        Item::Settings(_) | Item::DeviceLabel(_) => return None,
    };
    Some(TrashNode {
        id: entry.id.clone(),
        kind: entry.kind,
        parent_id,
        container_id,
        merged_into,
        trashed_at,
    })
}

/// What the trash lists: the items trashed on their own, newest rules from core.
pub fn roots(model: &VaultModel, now_secs: i64) -> Vec<TrashRoot> {
    trash_roots(&nodes(model), now_secs)
}

/// Ids of everything hidden from the normal views, because it or something above
/// it is in the trash.
pub fn hidden(model: &VaultModel) -> std::collections::HashSet<String> {
    trash_hidden(&nodes(model))
}

/// Ids a client should delete for good: in the trash longer than the retention.
pub fn expired(model: &VaultModel, now_secs: i64) -> Vec<String> {
    trash_expired(&nodes(model), now_secs)
}

/// The write that puts `id` in the trash.
pub fn trash(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
    now: &str,
) -> Result<Option<PendingWrite>, CoreError> {
    let Some(entry) = trash_target(model, id) else {
        return Ok(None);
    };
    let raw = trash_write(entry.kind, &entry.raw, now)?;
    Ok(Some(editor.put(id, &entry.content_type, raw)))
}

/// The write that takes `id` out of the trash, moving it out of a parent or
/// container that is still in there.
pub fn restore(
    editor: &Editor<'_>,
    model: &VaultModel,
    id: &str,
) -> Result<Option<PendingWrite>, CoreError> {
    let Some(entry) = trash_target(model, id) else {
        return Ok(None);
    };
    let rehome = trash_restore_plan(&nodes(model), id);
    let raw = trash_restore_write(entry.kind, &entry.raw, rehome.as_ref())?;
    Ok(Some(editor.put(id, &entry.content_type, raw)))
}

/// The deletes for `ids` and everything inside them.
pub fn purge(editor: &Editor<'_>, model: &VaultModel, ids: &[String]) -> Vec<PendingWrite> {
    trash_purge_plan(&nodes(model), ids)
        .into_iter()
        .filter_map(|id| {
            let entry = model.get(&id)?;
            Some(editor.delete(&id, &entry.content_type))
        })
        .collect()
}

/// The deletes for everything in the trash past the retention period, and the
/// edits that unlink the live contacts from any contact going with it.
///
/// `model` must be a complete, current read: an item this device is missing
/// could be inside something about to go. [`crate::VaultHandle::sweep_trash`]
/// makes that read first.
pub(crate) fn expired_writes(
    editor: &Editor<'_>,
    model: &VaultModel,
    now_secs: i64,
) -> Result<Vec<PendingWrite>, CoreError> {
    let due = expired(model, now_secs);
    let mut writes = if due.is_empty() {
        Vec::new()
    } else {
        purge_unlinking(editor, model, &due)?
    };
    let going: HashSet<String> = writes.iter().map(|write| write.id.clone()).collect();
    writes.extend(
        abandoned_chat_parts(model, now_secs)
            .into_iter()
            .filter(|id| !going.contains(*id))
            .filter_map(|id| Some(editor.delete(id, &model.get(id)?.content_type))),
    );
    Ok(writes)
}

/// How long a part may go without its conversation. An import writes the
/// conversation last, and may be running on another device, or be waiting for
/// it to come back online.
const ABANDONED_PART_SECS: i64 = 7 * 24 * 60 * 60;

/// Parts left by an import that never finished, whose files nothing can reach.
fn abandoned_chat_parts(model: &VaultModel, now_secs: i64) -> Vec<&str> {
    model
        .chat_parts()
        .filter(|part| part.readable && model.get(&part.conversation_id).is_none())
        .filter(|part| {
            created_secs(&part.raw).is_some_and(|created| now_secs - created > ABANDONED_PART_SECS)
        })
        .map(|part| part.id.as_str())
        .collect()
}

fn created_secs(raw: &str) -> Option<i64> {
    let payload: serde_json::Value = serde_json::from_str(raw).ok()?;
    let created: jiff::Timestamp = payload.get("createdAt")?.as_str()?.parse().ok()?;
    Some(created.as_second())
}

/// The deletes for `ids` and everything inside them, and the edits that unlink
/// the live contacts and conversations from any contact going.
pub fn purge_unlinking(
    editor: &Editor<'_>,
    model: &VaultModel,
    ids: &[String],
) -> Result<Vec<PendingWrite>, CoreError> {
    let mut writes = purge(editor, model, ids);
    let gone: HashSet<&str> = writes.iter().map(|write| write.id.as_str()).collect();
    let hidden = hidden(model);
    let mut unlinks = Vec::new();
    for card in model.contacts() {
        // A card from a newer build cannot be rewritten, and must not hold up the rest.
        if !card.readable || gone.contains(card.id.as_str()) || hidden.contains(&card.id) {
            continue;
        }
        if let Some(draft) = without_links_to(card.draft(), &gone) {
            unlinks.push(editor.contact(&card.id, &draft)?);
        }
    }
    // A trashed conversation can be restored, so it is unlinked too.
    for chat in model.chat_conversations() {
        if !chat.readable || gone.contains(chat.id.as_str()) {
            continue;
        }
        let mut draft = chat.draft();
        let mut changed = false;
        for person in &mut draft.participants {
            if person
                .contact_id
                .as_deref()
                .is_some_and(|id| gone.contains(id))
            {
                person.contact_id = None;
                changed = true;
            }
        }
        if changed {
            unlinks.push(editor.chat_conversation(&chat.id, &draft)?);
        }
    }
    writes.extend(unlinks);
    Ok(writes)
}

/// `draft` without its links to any of `gone`, or `None` when it has none.
fn without_links_to(mut draft: CoreContactDraft, gone: &HashSet<&str>) -> Option<CoreContactDraft> {
    let profile = draft.profile.as_mut()?;
    let mut changed = false;
    for links in [
        &mut profile.family,
        &mut profile.friends,
        &mut profile.colleagues,
    ] {
        let before = links.len();
        links.retain(|link| {
            link.contact_id
                .as_deref()
                .is_none_or(|id| !gone.contains(id))
        });
        changed |= links.len() != before;
    }
    changed.then_some(draft)
}

fn trash_target<'a>(model: &'a VaultModel, id: &str) -> Option<&'a crate::model::Entry> {
    model
        .get(id)
        .filter(|entry| trash_node(id, entry.kind, &entry.raw).is_some())
        .filter(|entry| entry.kind != CorePayloadKind::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edits::new_id;
    use sealbook_core::{local_vault_apply, outbox_push, LocalVault, Outbox};
    use sealbook_protocol::NOTE_CONTENT_TYPE;

    const NOW: &str = "2026-11-25T10:00:00Z";
    const LATER: &str = "2026-11-26T10:00:00Z";

    fn note(title: &str) -> String {
        serde_json::json!({"@type": "Note", "version": 1, "title": title, "body": ""}).to_string()
    }

    fn model_with(notes: &[(&str, &str)]) -> (VaultModel, LocalVault) {
        let rows: Vec<_> = notes
            .iter()
            .map(|(id, title)| sealbook_core::LocalObject {
                id: (*id).into(),
                content_type: NOTE_CONTENT_TYPE.into(),
                revision: 1,
                tombstone: false,
                payload: note(title),
            })
            .collect();
        let vault = local_vault_apply(&LocalVault::default(), &rows, 1, 1);
        (VaultModel::rebuild(&vault, &Outbox::default()), vault)
    }

    #[test]
    fn a_trashed_note_is_hidden_listed_and_restored() {
        let id = new_id();
        let (mut model, vault) = model_with(&[(&id, "Plan")]);
        let editor = Editor::new(&vault, LATER);
        let write = trash(&editor, &model, &id, LATER).unwrap().unwrap();
        let outbox = outbox_push(&Outbox::default(), write);
        model.update(&vault, &outbox, std::slice::from_ref(&id), false);

        assert!(hidden(&model).contains(&id));
        let listed = roots(&model, 1_795_000_000);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);

        let write = restore(&editor, &model, &id).unwrap().unwrap();
        let outbox = outbox_push(&outbox, write);
        model.update(&vault, &outbox, std::slice::from_ref(&id), false);
        assert!(hidden(&model).is_empty());
        assert!(roots(&model, 1_795_000_000).is_empty());
    }

    #[test]
    fn a_part_without_its_conversation_goes_once_it_is_old() {
        let id = new_id();
        let part = serde_json::json!({
            "@type": "ChatPart",
            "version": 1,
            "conversationId": new_id(),
            "createdAt": NOW,
        })
        .to_string();
        let vault = local_vault_apply(
            &LocalVault::default(),
            &[sealbook_core::LocalObject {
                id: id.clone(),
                content_type: sealbook_protocol::CHAT_PART_CONTENT_TYPE.into(),
                revision: 1,
                tombstone: false,
                payload: part,
            }],
            1,
            1,
        );
        let model = VaultModel::rebuild(&vault, &Outbox::default());
        let editor = Editor::new(&vault, NOW);
        let made = NOW.parse::<jiff::Timestamp>().unwrap().as_second();
        assert!(expired_writes(&editor, &model, made + 60)
            .unwrap()
            .is_empty());
        let writes = expired_writes(&editor, &model, made + ABANDONED_PART_SECS + 1).unwrap();
        assert_eq!(writes.len(), 1);
        assert!(writes[0].tombstone && writes[0].id == id);
    }

    #[test]
    fn purging_deletes_the_item_and_unknown_ids_are_ignored() {
        let id = new_id();
        let (model, vault) = model_with(&[(&id, "Plan")]);
        let editor = Editor::new(&vault, NOW);
        let writes = purge(&editor, &model, &[id.clone(), new_id()]);
        assert_eq!(writes.len(), 1);
        assert!(writes[0].tombstone);
        assert_eq!(writes[0].id, id);
    }

    #[test]
    fn something_that_is_not_in_the_model_cannot_be_trashed() {
        let (model, vault) = model_with(&[]);
        let editor = Editor::new(&vault, NOW);
        assert!(trash(&editor, &model, &new_id(), NOW).unwrap().is_none());
        assert!(restore(&editor, &model, &new_id()).unwrap().is_none());
    }

    #[test]
    fn nodes_read_from_the_parsed_item_match_parsing_the_raw_payload() {
        let (parent, child) = (new_id(), new_id());
        let (mut model, vault) = model_with(&[(&parent, "Parent"), (&child, "Child")]);
        let editor = Editor::new(&vault, LATER);
        let write = trash(&editor, &model, &parent, LATER).unwrap().unwrap();
        let outbox = outbox_push(&Outbox::default(), write);
        model.update(&vault, &outbox, std::slice::from_ref(&parent), false);

        let from_items = nodes(&model);
        assert_eq!(from_items.len(), 2);
        for entry in model.entries() {
            let expected = trash_node(&entry.id, entry.kind, &entry.raw);
            assert_eq!(
                from_items.iter().find(|node| node.id == entry.id),
                expected.as_ref()
            );
        }
    }
}
