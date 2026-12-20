//! Keeping two files, or two folders, in one drive folder from sharing a name,
//! for writes about to be made. The rules are `sealbook-core`'s.

use std::collections::HashMap;

use sealbook_core::{
    drive_file_parse, drive_folder_parse, drive_give_back, drive_keep_apart, CoreDriveName,
    CoreError, PendingWrite,
};
use sealbook_protocol::{DRIVE_FILE_CONTENT_TYPE, DRIVE_FOLDER_CONTENT_TYPE};

use crate::{trash, EditContext};

pub use sealbook_core::CoreDriveRename as Renamed;

/// What a write puts in the drive, or `None` when it is not of a drive item.
fn placed(write: &PendingWrite) -> Option<CoreDriveName> {
    let (name, folder_id, is_folder, trashed) = match write.content_type.as_str() {
        DRIVE_FILE_CONTENT_TYPE => {
            let file = drive_file_parse(&write.id, &write.payload);
            (file.name, Some(file.folder_id), false, file.trashed_at)
        }
        DRIVE_FOLDER_CONTENT_TYPE => {
            let folder = drive_folder_parse(&write.id, &write.payload);
            (folder.name, folder.parent_id, true, folder.trashed_at)
        }
        _ => return None,
    };
    Some(CoreDriveName {
        id: write.id.clone(),
        name,
        folder_id,
        is_folder,
        hidden: write.tombstone || trashed.is_some(),
    })
}

/// `write`, of a drive item, under another name.
fn named(
    ctx: &EditContext<'_>,
    write: &PendingWrite,
    name: &str,
) -> Result<PendingWrite, CoreError> {
    if write.content_type == DRIVE_FOLDER_CONTENT_TYPE {
        let mut draft = drive_folder_parse(&write.id, &write.payload).draft();
        draft.name = name.to_string();
        ctx.editor.drive_folder(&write.id, &draft)
    } else {
        let mut draft = drive_file_parse(&write.id, &write.payload).draft();
        draft.name = name.to_string();
        ctx.editor.drive_file(&write.id, &draft)
    }
}

/// `writes` under the names `renames` gives them.
fn renamed(
    ctx: &EditContext<'_>,
    mut writes: Vec<PendingWrite>,
    renames: &[Renamed],
) -> Result<Vec<PendingWrite>, CoreError> {
    let names: HashMap<&str, &str> = renames
        .iter()
        .map(|each| (each.id.as_str(), each.to.as_str()))
        .collect();
    for write in &mut writes {
        if let Some(name) = names.get(write.id.as_str()) {
            *write = named(ctx, write, name)?;
        }
    }
    Ok(writes)
}

/// `writes` with the names [`keep_apart`] took away given back: see
/// [`drive_give_back`].
pub fn give_back(
    ctx: &EditContext<'_>,
    writes: Vec<PendingWrite>,
    taken_away: &[Renamed],
) -> Result<Vec<PendingWrite>, CoreError> {
    let items: Vec<CoreDriveName> = writes.iter().filter_map(placed).collect();
    let renames = drive_give_back(&items, taken_away);
    renamed(ctx, writes, &renames)
}

/// `writes` with a new name for each drive item whose own is taken where it is
/// going: see [`drive_keep_apart`].
pub fn keep_apart(
    ctx: &EditContext<'_>,
    writes: Vec<PendingWrite>,
) -> Result<(Vec<PendingWrite>, Vec<Renamed>), CoreError> {
    let arriving: Vec<CoreDriveName> = writes.iter().filter_map(placed).collect();
    if arriving.iter().all(|item| item.hidden) {
        return Ok((writes, Vec::new()));
    }
    let hidden = trash::hidden(ctx.model);
    let files = ctx.model.drive_files().map(|file| CoreDriveName {
        id: file.id.clone(),
        name: file.name.clone(),
        folder_id: Some(file.folder_id.clone()),
        is_folder: false,
        hidden: hidden.contains(&file.id),
    });
    let folders = ctx.model.drive_folders().map(|folder| CoreDriveName {
        id: folder.id.clone(),
        name: folder.name.clone(),
        folder_id: folder.parent_id.clone(),
        is_folder: true,
        hidden: hidden.contains(&folder.id),
    });
    let drive: Vec<CoreDriveName> = files.chain(folders).collect();
    let renames = drive_keep_apart(&drive, &arriving);
    Ok((renamed(ctx, writes, &renames)?, renames))
}

#[cfg(test)]
mod tests {
    use sealbook_core::{
        default_drive_folder_id, outbox_push, CoreDriveFileDraft, CoreDriveFolderDraft,
        CoreNoteAttachment, LocalVault, Outbox,
    };

    use super::*;
    use crate::edits::Editor;
    use crate::model::VaultModel;

    const NOW: &str = "2026-12-20T10:00:00Z";

    /// `(id, name, where it is)`.
    type Item<'a> = (&'a str, &'a str, &'a str);

    fn folder(ctx: &EditContext<'_>, (id, name, parent): Item<'_>) -> PendingWrite {
        let draft = CoreDriveFolderDraft {
            name: name.into(),
            parent_id: Some(parent.into()),
            ..Default::default()
        };
        ctx.editor.drive_folder(id, &draft).unwrap()
    }

    fn file(ctx: &EditContext<'_>, (id, name, folder): Item<'_>) -> PendingWrite {
        let draft = CoreDriveFileDraft {
            name: name.into(),
            folder_id: folder.into(),
            file: Some(CoreNoteAttachment {
                id: id.into(),
                adk: "key".into(),
                content_hash: "hash".into(),
                chunk_size: 1,
                chunk_count: 1,
                byte_size: 1,
                filename: name.into(),
                mime_type: "text/plain".into(),
                extra: "{}".into(),
                ..Default::default()
            }),
            preview: None,
            modified_at: None,
            raw: None,
        };
        ctx.editor.drive_file(id, &draft).unwrap()
    }

    /// The names `arriving` ends up with in a drive that holds `there`.
    fn names(
        there: impl Fn(&EditContext<'_>) -> Vec<PendingWrite>,
        arriving: impl Fn(&EditContext<'_>) -> Vec<PendingWrite>,
    ) -> Vec<String> {
        let vault = LocalVault::default();
        let mut outbox = Outbox::default();
        let context = |model| EditContext {
            editor: Editor::new(&vault, NOW),
            model,
            now: NOW,
        };
        let empty = VaultModel::rebuild(&vault, &outbox);
        for write in there(&context(&empty)) {
            outbox = outbox_push(&outbox, write);
        }
        let model = VaultModel::rebuild(&vault, &outbox);
        let ctx = context(&model);
        let (writes, renamed) = keep_apart(&ctx, arriving(&ctx)).unwrap();
        let named: Vec<(String, String)> = writes
            .iter()
            .map(|write| (write.id.clone(), placed(write).unwrap().name))
            .collect();
        for each in &renamed {
            assert!(named.contains(&(each.id.clone(), each.to.clone())));
            assert_ne!(each.from, each.to);
        }
        named.into_iter().map(|(_, name)| name).collect()
    }

    #[test]
    fn whatever_arrives_second_is_numbered() {
        let root = default_drive_folder_id();
        let there = |ctx: &EditContext<'_>| {
            vec![
                folder(ctx, ("f", "v1.2", &root)),
                file(ctx, ("a", "a.txt", &root)),
                file(ctx, ("a2", "a (2).txt", &root)),
                file(ctx, ("other", "b.txt", "f")),
            ]
        };
        let arriving = |ctx: &EditContext<'_>| {
            vec![
                file(ctx, ("1", "a.txt", &root)),
                file(ctx, ("2", "a.txt", &root)),
                file(ctx, ("3", "b.txt", &root)),
                file(ctx, ("4", "v1.2", &root)),
                folder(ctx, ("5", "v1.2", &root)),
                // One whose folder is gone shows at the top.
                file(ctx, ("6", "b.txt", "missing")),
            ]
        };
        assert_eq!(
            names(there, arriving),
            [
                "a (3).txt",
                "a (4).txt",
                "b.txt",
                "v1.2",
                "v1.2 (2)",
                "b (2).txt"
            ]
        );
    }

    #[test]
    fn an_item_does_not_clash_with_itself_or_with_the_trash() {
        let root = default_drive_folder_id();
        let there = |ctx: &EditContext<'_>| {
            let binned = file(ctx, ("binned", "b.txt", &root));
            let raw = sealbook_core::trash_write(
                sealbook_core::CorePayloadKind::DriveFile,
                &binned.payload,
                NOW,
            )
            .unwrap();
            vec![
                file(ctx, ("a", "a.txt", &root)),
                PendingWrite {
                    payload: raw,
                    ..binned
                },
            ]
        };
        let arriving = |ctx: &EditContext<'_>| {
            vec![
                file(ctx, ("a", "a.txt", &root)),
                file(ctx, ("b", "b.txt", &root)),
            ]
        };
        assert_eq!(names(there, arriving), ["a.txt", "b.txt"]);
    }

    #[test]
    fn items_put_in_a_folder_made_with_them_are_kept_apart() {
        let root = default_drive_folder_id();
        let arriving = |ctx: &EditContext<'_>| {
            vec![
                folder(ctx, ("new", "New", &root)),
                file(ctx, ("1", "a", "new")),
                file(ctx, ("2", "a", "new")),
            ]
        };
        let there = |ctx: &EditContext<'_>| vec![file(ctx, ("top", "a", &root))];
        assert_eq!(names(there, arriving), ["New", "a", "a (2)"]);
    }
}
