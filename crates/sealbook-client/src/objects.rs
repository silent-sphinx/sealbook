//! Reading and writing the collection's contents: the typed helpers callers
//! use, and the sealed object I/O underneath them.

use uuid::Uuid;

use sealbook_crypto::{content_digest, encrypt_object, object_aad};
use sealbook_protocol::envelope::seal_envelope;
use sealbook_protocol::{
    BatchObject, ManifestEntry, PutObjectRequest, PutObjectsRequest, PutObjectsResponse,
    MAX_BATCH_OBJECTS, MAX_PADDED_OBJECT_SIZE,
};
use sealbook_protocol::{
    ACCOUNT_SETTINGS_ID, ADDRESS_BOOK_CONTENT_TYPE, BOOKMARK_COLLECTION_CONTENT_TYPE,
    BOOKMARK_CONTENT_TYPE, CALENDAR_CONTENT_TYPE, CALENDAR_EVENT_CONTENT_TYPE,
    CHAT_COLLECTION_CONTENT_TYPE, CHAT_CONVERSATION_CONTENT_TYPE, DEFAULT_ADDRESS_BOOK_ID,
    DEFAULT_ADDRESS_BOOK_NAME, DEFAULT_BOOKMARK_COLLECTION_ID, DEFAULT_BOOKMARK_COLLECTION_NAME,
    DEFAULT_CALENDAR_COLOR, DEFAULT_CALENDAR_ID, DEFAULT_CALENDAR_NAME, DEFAULT_NOTEBOOK_ID,
    DEFAULT_NOTEBOOK_NAME, DEFAULT_TASK_LIST_ID, DEFAULT_TASK_LIST_NAME, DEVICE_LABEL_CONTENT_TYPE,
    DRIVE_FILE_CONTENT_TYPE, DRIVE_FOLDER_CONTENT_TYPE, JSCONTACT_CONTENT_TYPE,
    NOTEBOOK_CONTENT_TYPE, NOTE_CONTENT_TYPE, SEALED_CONTENT_TYPE, TASK_CONTENT_TYPE,
    TASK_LIST_CONTENT_TYPE,
};

use crate::{ClientError, SealbookClient};
use sealbook_core::{
    device_entries, device_label_ensure, device_label_rename, local_vault_apply, manifest_apply,
    open_stored, stale_device_labels, unreadable_rows, write_guard, BucketedManifest,
    CoreAddressBookDraft, CoreCalendarDraft, CoreCalendarEventDraft, CoreDeviceEntry,
    CoreDeviceKind, CoreDeviceLabelObject, FlushWrite, LocalObject, LocalVault, ManifestPlan,
    RowOutcome, StoredRow,
};

/// One object's encrypted bytes, waiting to be written.
///
/// What a batch is made of: the sealing is done per object, but the revision each
/// one takes and the manifest they are all written under are decided once, for
/// the batch.
pub(crate) struct PendingWrite {
    id: Uuid,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    padded_size: usize,
    tombstone: bool,
}

struct PlainObject {
    id: Uuid,
    content_type: String,
    plaintext: String,
}

/// Every object in the collection, with the rows this device could not read
/// counted rather than left out silently.
///
/// An export that quietly drops them is a backup missing objects the account
/// still holds, so the count travels with the objects and the caller says so.
pub struct ExportedVault {
    pub objects: Vec<ExportedObject>,
    pub unreadable: u64,
}

/// One object as an export sees it: its id, the content type its envelope
/// carries, and its plaintext payload.
#[derive(Clone)]
pub struct ExportedObject {
    pub id: Uuid,
    pub content_type: String,
    pub payload: String,
}

/// Splits objects into batches that fit a single request, by the sizes core's
/// `write_batches` gives every client.
fn import_chunks(objects: &[ExportedObject]) -> Vec<&[ExportedObject]> {
    let lengths: Vec<u64> = objects
        .iter()
        .map(|object| object.payload.len() as u64)
        .collect();
    let mut rest = objects;
    let mut chunks = Vec::new();
    for count in sealbook_core::write_batches(&lengths) {
        let (chunk, tail) = rest.split_at(count as usize);
        chunks.push(chunk);
        rest = tail;
    }
    chunks
}

/// What [`SealbookClient::send_flush_batch`] did with a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlushSend {
    /// The server's copy of these outbox writes (by id) changed since the plan,
    /// so nothing was sent: catch up, plan again, and pass the next `attempt`.
    Moved {
        moved: Vec<String>,
    },
    Sent(FlushSent),
}

/// A batch that reached the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushSent {
    /// The vault row each id was written as, in batch order. Empty when every
    /// write was a copy an earlier attempt had already stored.
    pub rows: Vec<LocalObject>,
    /// The outbox writes this batch settles, to take out with core's
    /// `outbox_settle_sent`: the copies already on the server are among them.
    pub settles: Vec<String>,
    /// What to tell the person, for the writes sent now.
    pub notices: Vec<String>,
    /// The collection's latest revision before the batch, and the key epoch it
    /// was sealed under.
    pub revision_before: u64,
    pub key_epoch: u64,
}

impl FlushSent {
    /// The device's copy with the batch folded in.
    ///
    /// Revisions between the one this batch started from and its own belong to
    /// other devices and are still to be walked, so the copy's mark only moves
    /// when there are none.
    pub fn apply(&self, vault: &LocalVault) -> LocalVault {
        let newest = self.revision_before + self.rows.len() as u64;
        let mark = if vault.latest_revision == self.revision_before {
            newest
        } else {
            vault.latest_revision
        };
        local_vault_apply(vault, &self.rows, mark, self.key_epoch)
    }
}

/// The distinct, sorted ids of a batch, refusing one the manifest could not
/// describe: it holds one entry per id, and it is signed once for the whole
/// batch.
fn batch_ids(mut ids: Vec<Uuid>) -> Result<Vec<Uuid>, ClientError> {
    if ids.len() > MAX_BATCH_OBJECTS {
        return Err(ClientError::BatchTooLarge(ids.len()));
    }
    let distinct = ids.len();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != distinct {
        return Err(ClientError::DuplicateInBatch);
    }
    Ok(ids)
}

/// The clock for the container and calendar writers, whose callers here pass a
/// draft and no time. The clock is the client's: core has none.
fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl SealbookClient {
    pub async fn put_contact(
        &mut self,
        object_id: Uuid,
        jscontact: &str,
    ) -> Result<u64, ClientError> {
        self.put_sealed(object_id, jscontact.as_bytes(), JSCONTACT_CONTENT_TYPE)
            .await
    }

    /// Writes up to `MAX_BATCH_OBJECTS` contacts in one request.
    ///
    /// What an import should use: one round trip and one manifest signature for
    /// the whole batch instead of one of each per contact, and the per-minute
    /// write cap then bounds objects rather than requests. Larger imports are
    /// sent in several calls.
    ///
    /// Returns the revision the last contact took, or 0 if the batch was empty.
    pub async fn put_contacts(&mut self, contacts: &[(Uuid, &str)]) -> Result<u64, ClientError> {
        self.put_sealed_batch(contacts, JSCONTACT_CONTENT_TYPE)
            .await
    }

    pub async fn delete_contact(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    /// Writes an address book, merging onto `draft.raw`. This used to rebuild the
    /// record from the name alone, so a write dropped any key another client had
    /// put there.
    pub async fn put_address_book(
        &mut self,
        object_id: Uuid,
        draft: &CoreAddressBookDraft,
    ) -> Result<u64, ClientError> {
        let plaintext = sealbook_core::address_book_write(draft, &now_rfc3339())?;
        self.put_sealed(object_id, plaintext.as_bytes(), ADDRESS_BOOK_CONTENT_TYPE)
            .await
    }

    pub async fn ensure_default_address_book(&mut self) -> Result<Uuid, ClientError> {
        let books = self.list_address_books().await?;
        if books.iter().any(|(id, _)| *id == DEFAULT_ADDRESS_BOOK_ID) {
            return Ok(DEFAULT_ADDRESS_BOOK_ID);
        }
        self.put_address_book(
            DEFAULT_ADDRESS_BOOK_ID,
            &CoreAddressBookDraft {
                name: DEFAULT_ADDRESS_BOOK_NAME.to_string(),
                ..Default::default()
            },
        )
        .await?;
        Ok(DEFAULT_ADDRESS_BOOK_ID)
    }

    /// Every address book's stored payload, for a change that merges onto it.
    pub async fn list_address_book_payloads(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == ADDRESS_BOOK_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn delete_address_book(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    pub async fn list_address_books(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type != ADDRESS_BOOK_CONTENT_TYPE {
                continue;
            }
            out.push((
                obj.id,
                sealbook_core::address_book_parse(&obj.id.to_string(), &obj.plaintext).name,
            ));
        }
        out = ordered_containers(&DEFAULT_ADDRESS_BOOK_ID.to_string(), out);
        Ok(out)
    }

    pub async fn list_contacts(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type != JSCONTACT_CONTENT_TYPE {
                continue;
            }
            out.push((obj.id, obj.plaintext));
        }
        Ok(out)
    }

    pub async fn put_calendar_event(
        &mut self,
        object_id: Uuid,
        draft: &CoreCalendarEventDraft,
    ) -> Result<u64, ClientError> {
        let plaintext = sealbook_core::event_write(draft, &now_rfc3339())?;
        self.put_sealed(object_id, plaintext.as_bytes(), CALENDAR_EVENT_CONTENT_TYPE)
            .await
    }

    /// Writes a calendar, merging onto `draft.raw`.
    ///
    /// The `previous` payload matters here as it does for a notebook: this used
    /// to rebuild the record from the name and the colour, so a write dropped
    /// the favourite and archived flags the other clients had set, and declared
    /// `"1.0"` as a literal rather than the schema version this build speaks.
    pub async fn put_calendar(
        &mut self,
        object_id: Uuid,
        draft: &CoreCalendarDraft,
    ) -> Result<u64, ClientError> {
        let plaintext = sealbook_core::calendar_write(draft, &now_rfc3339())?;
        self.put_sealed(object_id, plaintext.as_bytes(), CALENDAR_CONTENT_TYPE)
            .await
    }

    /// Creates the reserved default calendar if the collection has none.
    ///
    /// The identity check is by id rather than by name, so a renamed default is
    /// still the default and a second one is never written.
    pub async fn ensure_default_calendar(&mut self) -> Result<Uuid, ClientError> {
        let calendars = self.list_calendars().await?;
        if calendars.iter().any(|(id, _)| *id == DEFAULT_CALENDAR_ID) {
            return Ok(DEFAULT_CALENDAR_ID);
        }
        self.put_calendar(
            DEFAULT_CALENDAR_ID,
            &CoreCalendarDraft {
                name: DEFAULT_CALENDAR_NAME.to_string(),
                color: DEFAULT_CALENDAR_COLOR.to_string(),
                ..Default::default()
            },
        )
        .await?;
        Ok(DEFAULT_CALENDAR_ID)
    }

    /// Every calendar, by name, with the default one first as the other clients
    /// list it.
    pub async fn list_calendars(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type != CALENDAR_CONTENT_TYPE {
                continue;
            }
            out.push((
                obj.id,
                sealbook_core::calendar_parse(&obj.id.to_string(), &obj.plaintext).name,
            ));
        }
        out = ordered_containers(&DEFAULT_CALENDAR_ID.to_string(), out);
        Ok(out)
    }

    /// Every calendar's stored payload, for a change that merges onto it.
    pub async fn list_calendar_payloads(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == CALENDAR_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn list_calendar_events(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == CALENDAR_EVENT_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn delete_calendar(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    pub async fn delete_calendar_event(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    pub async fn put_note(&mut self, object_id: Uuid, note: &str) -> Result<u64, ClientError> {
        self.put_sealed(object_id, note.as_bytes(), NOTE_CONTENT_TYPE)
            .await
    }

    /// Writes up to `MAX_BATCH_OBJECTS` notes in one request, as `put_contacts`
    /// does for contacts. Notes are the largest objects a vault holds, so a batch
    /// of them is bounded by the server's body limit well before the object
    /// count.
    pub async fn put_notes(&mut self, notes: &[(Uuid, &str)]) -> Result<u64, ClientError> {
        self.put_sealed_batch(notes, NOTE_CONTENT_TYPE).await
    }

    pub async fn delete_note(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    /// `previous` is the stored payload when this is a rename, so a key a
    /// notebook carries that this build does not own survives it. Before core
    /// owned the writer this rebuilt the record and dropped every such key.
    pub async fn put_notebook(
        &mut self,
        object_id: Uuid,
        name: &str,
        previous: Option<&str>,
    ) -> Result<u64, ClientError> {
        let stored = previous.map(|raw| sealbook_core::notebook_parse("", raw));
        let color = stored
            .as_ref()
            .and_then(|notebook| notebook.color.as_deref());
        let parent_id = stored
            .as_ref()
            .and_then(|notebook| notebook.parent_id.as_deref());
        self.put_notebook_nested(object_id, name, parent_id, color, previous)
            .await
    }

    /// As [`Self::put_notebook`], with the colour given rather than carried over.
    pub async fn put_notebook_colored(
        &mut self,
        object_id: Uuid,
        name: &str,
        color: Option<&str>,
        previous: Option<&str>,
    ) -> Result<u64, ClientError> {
        let parent_id = previous
            .map(|raw| sealbook_core::notebook_parse("", raw))
            .and_then(|notebook| notebook.parent_id);
        self.put_notebook_nested(object_id, name, parent_id.as_deref(), color, previous)
            .await
    }

    /// As [`Self::put_notebook`], with the parent and colour given rather than
    /// carried over. `None` for the parent is the top level.
    pub async fn put_notebook_nested(
        &mut self,
        object_id: Uuid,
        name: &str,
        parent_id: Option<&str>,
        color: Option<&str>,
        previous: Option<&str>,
    ) -> Result<u64, ClientError> {
        let stored = previous.map(|raw| sealbook_core::notebook_parse("", raw));
        let archived = stored.as_ref().is_some_and(|notebook| notebook.archived);
        let hide_from_all = stored
            .as_ref()
            .is_some_and(|notebook| notebook.hide_from_all);
        let plaintext = sealbook_core::notebook_write(
            name,
            parent_id,
            color,
            archived,
            hide_from_all,
            previous,
            &now_rfc3339(),
        )?;
        self.put_sealed(object_id, plaintext.as_bytes(), NOTEBOOK_CONTENT_TYPE)
            .await
    }

    pub async fn delete_notebook(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    pub async fn ensure_default_notebook(&mut self) -> Result<Uuid, ClientError> {
        let notebooks = self.list_notebooks().await?;
        if notebooks.iter().any(|(id, _)| *id == DEFAULT_NOTEBOOK_ID) {
            return Ok(DEFAULT_NOTEBOOK_ID);
        }
        self.put_notebook(DEFAULT_NOTEBOOK_ID, DEFAULT_NOTEBOOK_NAME, None)
            .await?;
        Ok(DEFAULT_NOTEBOOK_ID)
    }

    pub async fn list_notebooks(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type != NOTEBOOK_CONTENT_TYPE {
                continue;
            }
            out.push((
                obj.id,
                sealbook_core::notebook_parse(&obj.id.to_string(), &obj.plaintext).name,
            ));
        }
        out = ordered_containers(&DEFAULT_NOTEBOOK_ID.to_string(), out);
        Ok(out)
    }

    /// Every notebook's stored payload, for a change that merges onto it.
    pub async fn list_notebook_payloads(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == NOTEBOOK_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn list_drive_folder_payloads(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == DRIVE_FOLDER_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn list_drive_files(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == DRIVE_FILE_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn list_chat_collection_payloads(
        &mut self,
    ) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == CHAT_COLLECTION_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn list_chat_conversations(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == CHAT_CONVERSATION_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn list_notes(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == NOTE_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    /// Writes a task payload from `sealbook_core::task_write`, which keeps the
    /// keys a draft's `raw` carries.
    pub async fn put_task(&mut self, object_id: Uuid, task: &str) -> Result<u64, ClientError> {
        self.put_sealed(object_id, task.as_bytes(), TASK_CONTENT_TYPE)
            .await
    }

    /// Writes up to `MAX_BATCH_OBJECTS` tasks in one request.
    pub async fn put_tasks(&mut self, tasks: &[(Uuid, &str)]) -> Result<u64, ClientError> {
        self.put_sealed_batch(tasks, TASK_CONTENT_TYPE).await
    }

    pub async fn delete_task(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    /// Every task's stored payload.
    pub async fn list_tasks(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == TASK_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    /// Writes a task list from `sealbook_core::task_list_write`.
    pub async fn put_task_list(&mut self, object_id: Uuid, list: &str) -> Result<u64, ClientError> {
        self.put_sealed(object_id, list.as_bytes(), TASK_LIST_CONTENT_TYPE)
            .await
    }

    pub async fn delete_task_list(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    /// Every task list's stored payload.
    pub async fn list_task_list_payloads(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == TASK_LIST_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    /// Writes the default list if the account has none, as every other kind's
    /// `ensure_default_*` does.
    pub async fn ensure_default_task_list(&mut self) -> Result<Uuid, ClientError> {
        let lists = self.list_task_list_payloads().await?;
        if lists.iter().any(|(id, _)| *id == DEFAULT_TASK_LIST_ID) {
            return Ok(DEFAULT_TASK_LIST_ID);
        }
        let plaintext = sealbook_core::task_list_write(
            &sealbook_core::CoreTaskListDraft {
                name: DEFAULT_TASK_LIST_NAME.to_string(),
                ..Default::default()
            },
            &now_rfc3339(),
        )?;
        self.put_task_list(DEFAULT_TASK_LIST_ID, &plaintext).await?;
        Ok(DEFAULT_TASK_LIST_ID)
    }

    /// The account settings as stored, or the defaults when none were ever
    /// written. The object keeps its own id, so there is at most one.
    pub async fn account_settings(
        &mut self,
    ) -> Result<sealbook_core::CoreAccountSettings, ClientError> {
        for obj in self.listed_objects().await? {
            if obj.id == ACCOUNT_SETTINGS_ID
                && obj.content_type == sealbook_core::ACCOUNT_SETTINGS_CONTENT_TYPE
            {
                return Ok(sealbook_core::settings_parse(&obj.plaintext));
            }
        }
        Ok(sealbook_core::default_account_settings())
    }

    /// Writes settings from `sealbook_core::settings_write`.
    pub async fn put_account_settings(&mut self, settings: &str) -> Result<u64, ClientError> {
        self.put_sealed(
            ACCOUNT_SETTINGS_ID,
            settings.as_bytes(),
            sealbook_core::ACCOUNT_SETTINGS_CONTENT_TYPE,
        )
        .await
    }

    pub async fn put_bookmark(
        &mut self,
        object_id: Uuid,
        bookmark: &str,
    ) -> Result<u64, ClientError> {
        self.put_sealed(object_id, bookmark.as_bytes(), BOOKMARK_CONTENT_TYPE)
            .await
    }

    /// Writes up to `MAX_BATCH_OBJECTS` bookmarks in one request, as
    /// `put_contacts` does for contacts. What an import of a browser's exported
    /// bookmarks should use.
    pub async fn put_bookmarks(&mut self, bookmarks: &[(Uuid, &str)]) -> Result<u64, ClientError> {
        self.put_sealed_batch(bookmarks, BOOKMARK_CONTENT_TYPE)
            .await
    }

    pub async fn delete_bookmark(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    pub async fn list_bookmarks(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == BOOKMARK_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    /// Writes a collection. `previous` is the stored payload when this is a
    /// rename, so `parentId`, `color` and any key a later build added survive it.
    pub async fn put_bookmark_collection(
        &mut self,
        object_id: Uuid,
        name: &str,
        previous: Option<&str>,
    ) -> Result<u64, ClientError> {
        let mut draft = previous
            .map(|raw| {
                sealbook_core::bookmark_collection_parse(&object_id.to_string(), raw).draft()
            })
            .unwrap_or_default();
        draft.name = name.to_string();
        let plaintext = sealbook_core::bookmark_collection_write(&draft, &now_rfc3339())?;
        self.put_sealed(
            object_id,
            plaintext.as_bytes(),
            BOOKMARK_COLLECTION_CONTENT_TYPE,
        )
        .await
    }

    /// Writes a collection from a whole draft, for a caller that sets its place
    /// in the tree or its colour as well as its name.
    pub async fn put_bookmark_collection_draft(
        &mut self,
        object_id: Uuid,
        draft: &sealbook_core::CoreBookmarkCollectionDraft,
    ) -> Result<u64, ClientError> {
        let plaintext = sealbook_core::bookmark_collection_write(draft, &now_rfc3339())?;
        self.put_sealed(
            object_id,
            plaintext.as_bytes(),
            BOOKMARK_COLLECTION_CONTENT_TYPE,
        )
        .await
    }

    /// Every collection's stored payload.
    pub async fn list_bookmark_collection_payloads(
        &mut self,
    ) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type == BOOKMARK_COLLECTION_CONTENT_TYPE {
                out.push((obj.id, obj.plaintext));
            }
        }
        Ok(out)
    }

    pub async fn delete_bookmark_collection(
        &mut self,
        object_id: Uuid,
    ) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    pub async fn ensure_default_bookmark_collection(&mut self) -> Result<Uuid, ClientError> {
        let collections = self.list_bookmark_collections().await?;
        if collections
            .iter()
            .any(|(id, _)| *id == DEFAULT_BOOKMARK_COLLECTION_ID)
        {
            return Ok(DEFAULT_BOOKMARK_COLLECTION_ID);
        }
        self.put_bookmark_collection(
            DEFAULT_BOOKMARK_COLLECTION_ID,
            DEFAULT_BOOKMARK_COLLECTION_NAME,
            None,
        )
        .await?;
        Ok(DEFAULT_BOOKMARK_COLLECTION_ID)
    }

    pub async fn list_bookmark_collections(&mut self) -> Result<Vec<(Uuid, String)>, ClientError> {
        let mut out = Vec::new();
        for obj in self.listed_objects().await? {
            if obj.content_type != BOOKMARK_COLLECTION_CONTENT_TYPE {
                continue;
            }
            out.push((
                obj.id,
                sealbook_core::bookmark_collection_parse(&obj.id.to_string(), &obj.plaintext).name,
            ));
        }
        out = ordered_containers(&DEFAULT_BOOKMARK_COLLECTION_ID.to_string(), out);
        Ok(out)
    }

    async fn device_labels(&mut self) -> Result<Vec<CoreDeviceLabelObject>, ClientError> {
        Ok(self
            .listed_objects()
            .await?
            .into_iter()
            .filter(|obj| obj.content_type == DEVICE_LABEL_CONTENT_TYPE)
            .map(|obj| CoreDeviceLabelObject {
                object_id: obj.id.to_string(),
                payload: obj.plaintext,
            })
            .collect())
    }

    async fn put_device_label(
        &mut self,
        label: &CoreDeviceLabelObject,
    ) -> Result<u64, ClientError> {
        let id = label
            .object_id
            .parse::<Uuid>()
            .map_err(|err| ClientError::Server(format!("device label id: {err}")))?;
        self.put_sealed(id, label.payload.as_bytes(), DEVICE_LABEL_CONTENT_TYPE)
            .await
    }

    /// Writes this device's label when it is missing or out of date, and
    /// returns the name it goes by.
    pub async fn ensure_device_label(
        &mut self,
        kind: CoreDeviceKind,
        platform: &str,
    ) -> Result<String, ClientError> {
        let device_id = self.state.as_ref().ok_or(ClientError::NoState)?.device_id;
        let mut labels = self.device_labels().await?;
        if let Some(label) = device_label_ensure(&labels, device_id, kind, platform)? {
            self.put_device_label(&label).await?;
            labels.retain(|stored| stored.object_id != label.object_id);
            labels.push(label);
        }
        Ok(device_entries(&[device_id], &labels, device_id)
            .remove(0)
            .name)
    }

    /// The verified roster's devices with their names, this device first.
    pub async fn device_entries(&mut self) -> Result<Vec<CoreDeviceEntry>, ClientError> {
        let current = self.state.as_ref().ok_or(ClientError::NoState)?.device_id;
        let roster: Vec<Uuid> = self
            .list_devices()
            .await?
            .into_iter()
            .map(|device| device.device_id)
            .collect();
        let labels = self.device_labels().await?;
        Ok(device_entries(&roster, &labels, current))
    }

    /// Renames any device on the roster. An empty name restores its default.
    pub async fn rename_device(&mut self, device_id: Uuid, name: &str) -> Result<(), ClientError> {
        if !self
            .list_devices()
            .await?
            .iter()
            .any(|device| device.device_id == device_id)
        {
            return Err(ClientError::Server(format!(
                "device {device_id} is not on this account's roster"
            )));
        }
        let labels = self.device_labels().await?;
        let label = device_label_rename(&labels, device_id, name)?;
        self.put_device_label(&label).await?;
        Ok(())
    }

    /// Tombstones labels left by revoked devices and by write races.
    pub async fn remove_stale_device_labels(&mut self) -> Result<usize, ClientError> {
        let roster: Vec<Uuid> = self
            .list_devices()
            .await?
            .into_iter()
            .map(|device| device.device_id)
            .collect();
        let labels = self.device_labels().await?;
        let stale = stale_device_labels(&roster, &labels);
        for id in &stale {
            if let Ok(id) = id.parse::<Uuid>() {
                self.write_object(id, Vec::new(), Vec::new(), 0, true)
                    .await?;
            }
        }
        Ok(stale.len())
    }

    /// How many rows the last read of the collection could not open, whatever
    /// their type. A typed `list_*` result leaves them out, so a caller that
    /// shows one says so from this.
    pub fn unreadable_in_last_read(&self) -> u64 {
        self.last_unreadable
    }

    /// Every live object in the collection, whatever its content type.
    ///
    /// The typed `list_*` helpers each filter to one content type and so cannot
    /// answer "all of it": an object written by a newer client, or by a feature
    /// this build does not have, belongs in an export of the account even though
    /// nothing here can read it. Sorted by content type then id, so an export
    /// written twice from the same vault is the same bytes.
    pub async fn export_objects(&mut self) -> Result<ExportedVault, ClientError> {
        let (objects, unreadable) = self.list_objects().await?;
        let mut out: Vec<ExportedObject> = objects
            .into_iter()
            .map(|obj| ExportedObject {
                id: obj.id,
                content_type: obj.content_type,
                payload: obj.plaintext,
            })
            .collect();
        out.sort_by(|a, b| a.content_type.cmp(&b.content_type).then(a.id.cmp(&b.id)));
        Ok(ExportedVault {
            objects: out,
            unreadable,
        })
    }

    /// Writes objects of any mix of content types back into the collection.
    ///
    /// The counterpart of `export_objects`: an import carries whatever the file
    /// holds, including a content type this build cannot read, so it cannot go
    /// through the typed `put_*` helpers or `put_sealed_batch`, which each seal a
    /// batch under one type. Ids are taken from the file rather than minted, so
    /// an object that is already in the collection takes a new revision.
    ///
    /// Sent in chunks bounded by both `MAX_BATCH_OBJECTS` and `MAX_BATCH_BYTES`,
    /// each its own request and manifest signature. A chunk that fails leaves the
    /// chunks before it written: there is no transaction spanning them, and a
    /// rerun is harmless because the ids are fixed.
    ///
    /// Returns the revision the last object took, or 0 if there was nothing to
    /// write.
    pub async fn import_objects(&mut self, objects: &[ExportedObject]) -> Result<u64, ClientError> {
        let mut revision = 0;
        for chunk in import_chunks(objects) {
            let ids = batch_ids(chunk.iter().map(|object| object.id).collect())?;
            let state = self.prepare_write(&ids).await?;
            let mut writes = Vec::with_capacity(chunk.len());
            for object in chunk {
                writes.push(self.seal_write(
                    object.id,
                    object.payload.as_bytes(),
                    &object.content_type,
                )?);
            }
            revision = self.write_batch_prepared(state, writes).await?;
        }
        Ok(revision)
    }

    async fn put_sealed(
        &mut self,
        object_id: Uuid,
        plaintext: &[u8],
        content_type: &str,
    ) -> Result<u64, ClientError> {
        // Read before sealing: `prepare_write` fixes the epoch to seal under.
        let state = self.prepare_write(&[object_id]).await?;
        let write = self.seal_write(object_id, plaintext, content_type)?;
        self.write_prepared(state, write).await
    }

    /// The bucket state a write folds into, with the cached collection key
    /// aligned to that state's epoch.
    ///
    /// Callers must seal after this, not before: the epoch a write signs comes
    /// from the manifest read here, and sealing under an older key stores a row
    /// nothing can decrypt or rotate.
    async fn prepare_write(&mut self, ids: &[Uuid]) -> Result<BucketedManifest, ClientError> {
        let state = self.manifest_bucket_state(ids).await?;
        self.align_key_epoch(state.plan.key_epoch).await?;
        Ok(state)
    }

    /// Brings the cached collection key up to `key_epoch`, or refuses the write.
    ///
    /// Refreshing needs only this device's X-Wing secret, so it happens here
    /// rather than sending the caller back for the password. A device that still
    /// cannot reach the epoch has been revoked or raced a second rotation.
    pub(crate) async fn align_key_epoch(&mut self, key_epoch: u64) -> Result<(), ClientError> {
        if self.key_epoch == key_epoch {
            return Ok(());
        }
        let refreshed = self.refresh_collection_key().await?;
        if refreshed != key_epoch {
            return Err(ClientError::StaleCollectionKey {
                expected: key_epoch,
                held: refreshed,
            });
        }
        Ok(())
    }

    /// Sends the leading writes of a flush plan as one batch, after checking
    /// each still holds what the plan expected.
    ///
    /// `batch` is core's `flush_batch_len` of the plan's writes, and `attempt`
    /// counts the plans already made for this flush: past the restart limit a
    /// collection that keeps moving is [`ClientError::CollectionBusy`]. The
    /// outbox and the device's copy are the caller's, so this takes neither and
    /// settles nothing; an error says how to sort it through
    /// [`ClientError::http_status`] and core's `flush_failure`.
    pub async fn send_flush_batch(
        &mut self,
        batch: &[FlushWrite],
        attempt: u32,
    ) -> Result<FlushSend, ClientError> {
        let ids = batch
            .iter()
            .map(|write| {
                Uuid::parse_str(&write.id)
                    .map_err(|err| ClientError::Server(format!("write id {}: {err}", write.id)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let held = self.manifest_bucket_state(&ids).await?;
        let guard = write_guard(batch, &held.entries, attempt)?;
        if !guard.moved.is_empty() {
            return Ok(FlushSend::Moved { moved: guard.moved });
        }

        let mut settles: Vec<String> = Vec::new();
        for write in batch {
            if !settles.contains(&write.settles) {
                settles.push(write.settles.clone());
            }
        }
        let sending: Vec<&FlushWrite> = batch
            .iter()
            .filter(|write| !guard.present.contains(&write.id))
            .collect();
        let notices = sending
            .iter()
            .filter_map(|write| write.notice.clone())
            .collect();
        let revision_before = held.plan.latest_revision;
        let key_epoch = held.plan.key_epoch;
        if sending.is_empty() {
            return Ok(FlushSend::Sent(FlushSent {
                rows: Vec::new(),
                settles,
                notices,
                revision_before,
                key_epoch,
            }));
        }

        self.align_key_epoch(key_epoch).await?;
        let mut sealed = Vec::with_capacity(sending.len());
        for write in &sending {
            let id = Uuid::parse_str(&write.id)
                .map_err(|err| ClientError::Server(format!("write id {}: {err}", write.id)))?;
            let mut pending = self.seal_write(id, write.payload.as_bytes(), &write.content_type)?;
            // The server drops the connection on an over-size body before it answers, so the
            // refusal is made here: it must reach the host as a 413 it will not retry, not as
            // a network failure it would retry for ever.
            if pending.padded_size > MAX_PADDED_OBJECT_SIZE {
                return Err(ClientError::Status {
                    status: 413,
                    message: format!(
                        "object {id} is {} bytes sealed, over the {MAX_PADDED_OBJECT_SIZE} byte limit",
                        pending.padded_size
                    ),
                });
            }
            pending.tombstone = write.tombstone;
            sealed.push(pending);
        }
        if sealed.len() == 1 {
            let only = sealed.remove(0);
            self.write_prepared(held, only).await?;
        } else {
            self.write_batch_prepared(held, sealed).await?;
        }
        let rows = sending
            .iter()
            .enumerate()
            .map(|(index, write)| LocalObject {
                id: write.id.clone(),
                content_type: write.content_type.clone(),
                revision: revision_before + index as u64 + 1,
                tombstone: write.tombstone,
                payload: if write.tombstone {
                    String::new()
                } else {
                    write.payload.clone()
                },
            })
            .collect();
        Ok(FlushSend::Sent(FlushSent {
            rows,
            settles,
            notices,
            revision_before,
            key_epoch,
        }))
    }

    /// Seals one object for a write, without sending it.
    fn seal_write(
        &self,
        object_id: Uuid,
        plaintext: &[u8],
        content_type: &str,
    ) -> Result<PendingWrite, ClientError> {
        let collection_id = self
            .state
            .as_ref()
            .ok_or(ClientError::NoState)?
            .collection_id;
        let key = self
            .collection_key
            .as_ref()
            .ok_or(ClientError::NoCollectionKey)?;
        let aad = object_aad(object_id.as_bytes(), collection_id.as_bytes());
        let enc = encrypt_object(key, &seal_envelope(content_type, plaintext), &aad)?;
        Ok(PendingWrite {
            id: object_id,
            nonce: enc.nonce.to_vec(),
            ciphertext: enc.ciphertext,
            padded_size: enc.padded_size,
            tombstone: false,
        })
    }

    /// Seals and writes several objects of one kind in a single request.
    async fn put_sealed_batch(
        &mut self,
        objects: &[(Uuid, &str)],
        content_type: &str,
    ) -> Result<u64, ClientError> {
        if objects.is_empty() {
            return Ok(0);
        }
        let ids = batch_ids(objects.iter().map(|(id, _)| *id).collect())?;
        let state = self.prepare_write(&ids).await?;
        let mut writes = Vec::with_capacity(objects.len());
        for (object_id, plaintext) in objects {
            writes.push(self.seal_write(*object_id, plaintext.as_bytes(), content_type)?);
        }
        self.write_batch_prepared(state, writes).await
    }

    /// Every live object in the collection, opened.
    ///
    /// Returns the objects and the number of rows this device could not read.
    /// A row the manifest vouched for that will not open is a local failure, a
    /// key epoch this device has not caught up to or a payload a newer build
    /// wrote, so it is counted rather than raised: raising it would lose every
    /// readable object behind one unreadable one. A key that opens none of the
    /// rows is raised, as core's `unreadable_rows` decides.
    async fn list_objects(&mut self) -> Result<(Vec<PlainObject>, u64), ClientError> {
        let collection_id = self
            .state
            .as_ref()
            .ok_or(ClientError::NoState)?
            .collection_id;
        let objects = self.fetch_verified_objects().await?.objects;
        let key = self
            .collection_key
            .as_ref()
            .ok_or(ClientError::NoCollectionKey)?;
        let outcomes: Vec<(Uuid, RowOutcome)> = objects
            .into_iter()
            .map(|obj| {
                let outcome = open_stored(
                    key,
                    collection_id,
                    &StoredRow {
                        id: obj.id,
                        tombstone: obj.tombstone,
                        nonce: &obj.nonce,
                        ciphertext: &obj.ciphertext,
                        padded_size: obj.padded_size,
                    },
                );
                (obj.id, outcome)
            })
            .collect();
        let unreadable = unreadable_rows(outcomes.iter().map(|(_, outcome)| outcome))?;
        self.last_unreadable = unreadable;
        let out = outcomes
            .into_iter()
            .filter_map(|(id, outcome)| match outcome {
                RowOutcome::Object {
                    content_type,
                    payload,
                } => Some(PlainObject {
                    id,
                    content_type,
                    plaintext: payload,
                }),
                RowOutcome::Deleted | RowOutcome::Unreadable { .. } => None,
            })
            .collect();
        Ok((out, unreadable))
    }

    /// Every readable object as `(id, content type, payload)`.
    pub(crate) async fn plain_objects(
        &mut self,
    ) -> Result<Vec<(Uuid, String, String)>, ClientError> {
        Ok(self
            .listed_objects()
            .await?
            .into_iter()
            .map(|object| (object.id, object.content_type, object.plaintext))
            .collect())
    }

    pub(crate) async fn put_plaintext(
        &mut self,
        object_id: Uuid,
        plaintext: &str,
        content_type: &str,
    ) -> Result<u64, ClientError> {
        self.put_sealed(object_id, plaintext.as_bytes(), content_type)
            .await
    }

    pub(crate) async fn tombstone(&mut self, object_id: Uuid) -> Result<u64, ClientError> {
        self.write_object(object_id, Vec::new(), Vec::new(), 0, true)
            .await
    }

    /// [`Self::list_objects`] for a caller that filters to one content type.
    ///
    /// A typed listing cannot say which type an unreadable row was, so it does
    /// not return the count; [`Self::unreadable_in_last_read`] holds it.
    async fn listed_objects(&mut self) -> Result<Vec<PlainObject>, ClientError> {
        Ok(self.list_objects().await?.0)
    }

    /// Writes one object, signing a manifest for the state the write produces.
    ///
    /// Only the bucket the object falls in is read, not the whole collection.
    /// Reading every entry per write is what made importing n objects cost O(n^2)
    /// bytes.
    async fn write_object(
        &mut self,
        object_id: Uuid,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        padded_size: usize,
        tombstone: bool,
    ) -> Result<u64, ClientError> {
        let state = self.prepare_write(&[object_id]).await?;
        self.write_prepared(
            state,
            PendingWrite {
                id: object_id,
                nonce,
                ciphertext,
                padded_size,
                tombstone,
            },
        )
        .await
    }

    /// Sends one write against a bucket state already read and a key already
    /// aligned to its epoch.
    async fn write_prepared(
        &mut self,
        state: BucketedManifest,
        write: PendingWrite,
    ) -> Result<u64, ClientError> {
        let (server, collection_id, token) = {
            let local = self.state.as_ref().ok_or(ClientError::NoState)?;
            (
                local.server.clone(),
                local.collection_id,
                local.session_token.clone().ok_or(ClientError::NoState)?,
            )
        };
        let PendingWrite {
            id: object_id,
            nonce,
            ciphertext,
            padded_size,
            tombstone,
        } = write;
        let revision = state.plan.latest_revision + 1;
        let written_seq = state.plan.manifest_seq + 1;
        let plan = ManifestPlan {
            manifest_seq: written_seq,
            key_epoch: state.plan.key_epoch,
            latest_revision: revision,
        };
        let applied = manifest_apply(
            &state,
            &sealbook_core::core_entries(&[ManifestEntry {
                id: object_id,
                revision,
                tombstone,
                content_digest: content_digest(&nonce, &ciphertext).to_vec(),
            }]),
        )?;
        let manifest = self.sign_manifest_root(&plan, &applied)?;

        let resp: sealbook_protocol::PutObjectResponse = self
            .put_json(
                &format!("{server}/v2/collections/{collection_id}/objects"),
                &PutObjectRequest {
                    id: object_id,
                    revision,
                    nonce,
                    ciphertext,
                    padded_size,
                    content_type: SEALED_CONTENT_TYPE.into(),
                    tombstone,
                    manifest,
                },
                Some(&token),
            )
            .await?;
        // The server stored the manifest this device signed, so that sequence is
        // now the floor: anything older served back is a rollback.
        self.accept_manifest_seq(written_seq)?;
        Ok(resp.revision)
    }

    /// Writes several objects under one manifest and one request.
    ///
    /// One `write_object` per object costs a round trip and a manifest signature
    /// each, and the per-minute write cap is reached at one object per request, so
    /// an import of any size was slow for reasons that had nothing to do with its
    /// bytes. This signs one manifest for the state the whole batch produces.
    ///
    /// Revisions run consecutively from the collection's next one, in the order
    /// given, because that is what the server assigns and the manifest commits to
    /// each of them. Sent against a bucket state already read and a key already
    /// aligned to that state's epoch.
    async fn write_batch_prepared(
        &mut self,
        state: BucketedManifest,
        writes: Vec<PendingWrite>,
    ) -> Result<u64, ClientError> {
        let (server, collection_id, token) = {
            let local = self.state.as_ref().ok_or(ClientError::NoState)?;
            (
                local.server.clone(),
                local.collection_id,
                local.session_token.clone().ok_or(ClientError::NoState)?,
            )
        };
        let written_seq = state.plan.manifest_seq + 1;
        let first_revision = state.plan.latest_revision + 1;

        let entries: Vec<ManifestEntry> = writes
            .iter()
            .enumerate()
            .map(|(index, write)| ManifestEntry {
                id: write.id,
                revision: first_revision + index as u64,
                tombstone: write.tombstone,
                content_digest: content_digest(&write.nonce, &write.ciphertext).to_vec(),
            })
            .collect();
        let plan = ManifestPlan {
            manifest_seq: written_seq,
            key_epoch: state.plan.key_epoch,
            latest_revision: first_revision + writes.len() as u64 - 1,
        };
        let applied = manifest_apply(&state, &sealbook_core::core_entries(&entries))?;
        let manifest = self.sign_manifest_root(&plan, &applied)?;

        let objects: Vec<BatchObject> = writes
            .into_iter()
            .zip(&entries)
            .map(|(write, entry)| BatchObject {
                id: write.id,
                revision: entry.revision,
                nonce: write.nonce,
                ciphertext: write.ciphertext,
                padded_size: write.padded_size,
                content_type: SEALED_CONTENT_TYPE.into(),
                tombstone: write.tombstone,
            })
            .collect();
        let resp: PutObjectsResponse = self
            .put_json(
                &format!("{server}/v2/collections/{collection_id}/objects/batch"),
                &PutObjectsRequest { objects, manifest },
                Some(&token),
            )
            .await?;
        self.accept_manifest_seq(written_seq)?;
        Ok(resp.latest_revision)
    }
}

fn ordered_containers(default_id: &str, rows: Vec<(Uuid, String)>) -> Vec<(Uuid, String)> {
    let items: Vec<sealbook_core::CoreOrderItem> = rows
        .iter()
        .map(|(id, name)| sealbook_core::CoreOrderItem {
            id: id.to_string(),
            name: name.clone(),
            ..Default::default()
        })
        .collect();
    sealbook_core::order_containers(default_id, &items)
        .iter()
        .filter_map(|id| rows.iter().find(|(row, _)| row.to_string() == *id).cloned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{import_chunks, ExportedObject};
    use sealbook_protocol::{MAX_BATCH_BYTES, MAX_BATCH_OBJECTS};
    use uuid::Uuid;

    fn sized(bytes: usize) -> ExportedObject {
        ExportedObject {
            id: Uuid::new_v4(),
            content_type: "application/sealbook.note+json".to_string(),
            payload: "x".repeat(bytes),
        }
    }

    #[test]
    fn a_batch_of_small_objects_is_bounded_by_the_count() {
        let objects: Vec<ExportedObject> =
            (0..MAX_BATCH_OBJECTS * 2 + 5).map(|_| sized(8)).collect();
        let chunks = import_chunks(&objects);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), MAX_BATCH_OBJECTS);
        assert_eq!(chunks[1].len(), MAX_BATCH_OBJECTS);
        assert_eq!(chunks[2].len(), 5);
        assert_eq!(
            chunks.iter().map(|chunk| chunk.len()).sum::<usize>(),
            objects.len()
        );
    }

    /// The bug this guards: batching on count alone sent a request past the
    /// server's body limit, and a vault of large notes could not be imported at
    /// all.
    #[test]
    fn a_batch_of_large_objects_is_bounded_by_the_bytes() {
        let megabyte = 1024 * 1024;
        let objects: Vec<ExportedObject> = (0..20).map(|_| sized(megabyte)).collect();
        let chunks = import_chunks(&objects);
        assert!(chunks.len() > 1, "20 MiB went out as one request");
        for chunk in &chunks {
            let bytes: usize = chunk
                .iter()
                .map(|object| sealbook_crypto::padded_len(object.payload.len()))
                .sum();
            assert!(
                bytes <= MAX_BATCH_BYTES,
                "a chunk carries {bytes} padded bytes, over the {MAX_BATCH_BYTES} budget"
            );
        }
        assert_eq!(
            chunks.iter().map(|chunk| chunk.len()).sum::<usize>(),
            objects.len()
        );
    }

    /// An object past the whole budget has to go out on its own rather than
    /// close an empty chunk, which would loop forever, or be dropped.
    #[test]
    fn an_object_larger_than_the_budget_goes_out_alone() {
        let objects = vec![sized(8), sized(MAX_BATCH_BYTES + 1), sized(8)];
        let chunks = import_chunks(&objects);
        assert_eq!(
            chunks.iter().map(|chunk| chunk.len()).collect::<Vec<_>>(),
            vec![1, 1, 1]
        );
    }

    #[test]
    fn nothing_to_import_is_no_requests() {
        assert!(import_chunks(&[]).is_empty());
    }

    // The envelope format itself is covered in `sealbook_protocol::envelope`,
    // which is where all three clients read it from. The walk and the row
    // classification are covered in `sealbook_core::sync`.
}
