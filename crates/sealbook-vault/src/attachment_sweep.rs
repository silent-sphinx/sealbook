//! Which stored attachments any payload still names, for deleting the rest at
//! the server, and how often to do it.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use sealbook_core::{attachment_references, LocalVault, Outbox};
use uuid::Uuid;

use crate::store::write_private;

pub const SWEEP_INTERVAL_SECS: i64 = 24 * 60 * 60;

const STAMP_FILE: &str = "attachment-sweep";

/// Every attachment id named anywhere in the saved vault or the outbox, trashed
/// items included, since a file goes only once its item is deleted for good. A
/// queued write's base counts too.
///
/// `Err` holds the number of entries that could not be read, any of which may
/// name a file.
pub fn referenced(vault: &LocalVault, outbox: &Outbox) -> Result<Vec<Uuid>, u64> {
    let stored = vault
        .objects
        .iter()
        .filter(|object| !object.tombstone)
        .map(|object| (object.content_type.as_str(), object.payload.as_str()));
    let queued = outbox
        .writes
        .iter()
        .chain(outbox.failed.iter().map(|failed| &failed.write))
        .flat_map(|write| {
            let current =
                (!write.tombstone).then_some((write.content_type.as_str(), write.payload.as_str()));
            let base = write
                .base
                .as_ref()
                .filter(|base| !base.tombstone)
                .map(|base| (base.content_type.as_str(), base.payload.as_str()));
            current.into_iter().chain(base)
        });

    let mut ids = BTreeSet::new();
    let mut unread = 0;
    for (content_type, raw) in stored.chain(queued) {
        let found = attachment_references(content_type, raw);
        ids.extend(found.ids);
        unread += u64::from(found.unread);
    }
    if unread > 0 {
        Err(unread)
    } else {
        Ok(ids.into_iter().collect())
    }
}

/// Whether a day has passed since the last sweep from this device. A missing
/// or unreadable stamp, or one in the future, is due.
pub fn due(account_dir: &Path, now_secs: i64) -> bool {
    let last = fs::read_to_string(account_dir.join(STAMP_FILE))
        .ok()
        .and_then(|text| text.trim().parse::<i64>().ok());
    match last {
        Some(last) if last <= now_secs => now_secs - last >= SWEEP_INTERVAL_SECS,
        _ => true,
    }
}

pub fn mark_swept(account_dir: &Path, now_secs: i64) -> std::io::Result<()> {
    write_private(
        &account_dir.join(STAMP_FILE),
        now_secs.to_string().as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealbook_core::{FailedWrite, LocalObject, PendingWrite, CONTACT_ATTACHMENTS_PROP};
    use sealbook_protocol::{JSCONTACT_CONTENT_TYPE, NOTE_CONTENT_TYPE, TASK_CONTENT_TYPE};
    use serde_json::{json, Value};

    const P1: &str = "00000000-0000-4000-8000-000000000001";
    const P2: &str = "00000000-0000-4000-8000-000000000002";
    const P3: &str = "00000000-0000-4000-8000-000000000003";
    const P4: &str = "00000000-0000-4000-8000-000000000004";

    fn object(content_type: &str, payload: Value) -> LocalObject {
        LocalObject {
            id: Uuid::new_v4().to_string(),
            content_type: content_type.into(),
            revision: 1,
            tombstone: false,
            payload: payload.to_string(),
        }
    }

    fn note(photos: &[&str]) -> Value {
        let attachments: Vec<Value> = photos.iter().map(|id| json!({"id": id})).collect();
        json!({"@type": "Note", "version": 1, "title": "t", "body": "", "attachments": attachments})
    }

    fn contact(photos: &[&str]) -> Value {
        let attachments: Vec<Value> = photos.iter().map(|id| json!({"id": id})).collect();
        json!({"@type": "Card", "version": "1.0", "name": {"full": "Ada"}, CONTACT_ATTACHMENTS_PROP: attachments})
    }

    fn vault(objects: Vec<LocalObject>) -> LocalVault {
        LocalVault {
            version: 1,
            latest_revision: 1,
            key_epoch: 1,
            objects,
        }
    }

    fn write(object: &LocalObject, base: Option<LocalObject>) -> PendingWrite {
        PendingWrite {
            id: object.id.clone(),
            content_type: object.content_type.clone(),
            tombstone: false,
            payload: object.payload.clone(),
            base,
            queued_at: "2026-12-05T00:00:00Z".into(),
        }
    }

    fn ids(list: &[&str]) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = list.iter().map(|id| Uuid::parse_str(id).unwrap()).collect();
        ids.sort();
        ids
    }

    #[test]
    fn notes_and_contacts_name_their_photos_and_trashed_ones_count() {
        let mut trashed = note(&[P3]);
        trashed["trashedAt"] = json!("2026-12-01T00:00:00Z");
        let vault = vault(vec![
            object(NOTE_CONTENT_TYPE, note(&[P1])),
            object(JSCONTACT_CONTENT_TYPE, contact(&[P2])),
            object(NOTE_CONTENT_TYPE, trashed),
            // A task's list is not an attachment list, and this entry holds no key.
            object(
                TASK_CONTENT_TYPE,
                json!({"title": "x", "attachments": [{"id": P4}]}),
            ),
        ]);
        assert_eq!(
            referenced(&vault, &Outbox::default()),
            Ok(ids(&[P1, P2, P3]))
        );
    }

    #[test]
    fn a_record_in_a_kind_this_build_does_not_know_counts() {
        let future = object(
            "application/sealbook.future+json",
            json!({"pages": [{"file": {"id": P1, "adk": "k"}}]}),
        );
        assert_eq!(
            referenced(&vault(vec![future]), &Outbox::default()),
            Ok(ids(&[P1]))
        );
    }

    #[test]
    fn a_record_with_a_key_and_no_id_stops_the_sweep() {
        let future = object(
            "application/sealbook.future+json",
            json!({"file": {"adk": "k"}}),
        );
        assert_eq!(referenced(&vault(vec![future]), &Outbox::default()), Err(1));
    }

    #[test]
    fn a_deleted_object_names_nothing() {
        let mut gone = object(NOTE_CONTENT_TYPE, note(&[P1]));
        gone.tombstone = true;
        assert_eq!(
            referenced(&vault(vec![gone]), &Outbox::default()),
            Ok(vec![])
        );
    }

    #[test]
    fn queued_and_refused_writes_and_their_bases_keep_their_photos() {
        let base = object(NOTE_CONTENT_TYPE, note(&[P1]));
        let mut edited = base.clone();
        edited.payload = note(&[P2]).to_string();
        let refused = object(JSCONTACT_CONTENT_TYPE, contact(&[P3]));
        let outbox = Outbox {
            version: 1,
            writes: vec![write(&edited, Some(base))],
            failed: vec![FailedWrite {
                write: write(&refused, None),
                reason: "conflict".into(),
            }],
        };
        assert_eq!(referenced(&vault(vec![]), &outbox), Ok(ids(&[P1, P2, P3])));
    }

    #[test]
    fn an_entry_with_no_id_stops_the_sweep() {
        let mut broken = note(&[P1]);
        broken["attachments"]
            .as_array_mut()
            .unwrap()
            .push(json!({"filename": "a.jpg"}));
        let vault = vault(vec![object(NOTE_CONTENT_TYPE, broken)]);
        assert_eq!(referenced(&vault, &Outbox::default()), Err(1));
    }

    #[test]
    fn attachments_that_are_not_a_list_stop_the_sweep() {
        let mut odd = contact(&[]);
        odd[CONTACT_ATTACHMENTS_PROP] = json!({"id": P1});
        let vault = vault(vec![object(JSCONTACT_CONTENT_TYPE, odd)]);
        assert_eq!(referenced(&vault, &Outbox::default()), Err(1));
    }

    #[test]
    fn a_note_that_is_not_json_stops_the_sweep() {
        let mut text = object(NOTE_CONTENT_TYPE, json!({}));
        text.payload = "plain text".into();
        assert_eq!(referenced(&vault(vec![text]), &Outbox::default()), Err(1));
    }

    #[test]
    fn a_sweep_is_due_once_a_day() {
        let dir = tempfile::tempdir().unwrap();
        assert!(due(dir.path(), 1_000));
        mark_swept(dir.path(), 1_000).unwrap();
        assert!(!due(dir.path(), 1_000 + SWEEP_INTERVAL_SECS - 1));
        assert!(due(dir.path(), 1_000 + SWEEP_INTERVAL_SECS));
        // A clock set back does not hold sweeps off for longer than a day.
        assert!(due(dir.path(), 999));
    }
}
