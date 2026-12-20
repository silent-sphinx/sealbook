//! Keeping two files, or two folders, in one drive folder from sharing a name.
//!
//! Nothing is ever replaced: whatever arrives second gets a number, as a
//! download does on disk. Files and folders are told apart, so a file can share
//! a name with a folder.

use std::collections::{HashMap, HashSet};

use sealbook_core::{drive_file_parse, drive_folder_parse, CoreError, PendingWrite};
use sealbook_protocol::{DRIVE_FILE_CONTENT_TYPE, DRIVE_FOLDER_CONTENT_TYPE};

use crate::{trash, EditContext};

/// An item that was given another name because its own was taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renamed {
    pub id: String,
    pub from: String,
    pub to: String,
}

/// `name` in two, at the dot that starts its extension. The second half is
/// empty when there is none.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.').filter(|dot| *dot > 0) {
        Some(dot) => name.split_at(dot),
        None => (name, ""),
    }
}

/// A file's `name`, or `name (2)`, `name (3)` and so on when that is taken.
pub(crate) fn free_file_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    let (stem, extension) = split_extension(name);
    free(name, stem, extension, taken)
}

fn free(name: &str, stem: &str, extension: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    (2..)
        .map(|n| format!("{stem} ({n}){extension}"))
        .find(|candidate| !taken(candidate))
        .expect("an unused name")
}

/// Whether `candidate` is what `name` becomes when it is taken.
pub(crate) fn is_numbered(candidate: &str, name: &str) -> bool {
    let (stem, extension) = split_extension(name);
    candidate
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_suffix(extension))
        .and_then(|rest| rest.strip_prefix(" (")?.strip_suffix(')'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

struct Placed {
    name: String,
    folder: Option<String>,
    is_folder: bool,
}

/// What a write puts in the drive, or `None` when it is not a live drive item.
fn placed(write: &PendingWrite) -> Option<Placed> {
    if write.tombstone {
        return None;
    }
    let (name, folder, is_folder, trashed) = match write.content_type.as_str() {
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
    trashed.is_none().then_some(Placed {
        name,
        folder,
        is_folder,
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

/// `writes` with the names [`keep_apart`] took away given back, leaving alone
/// any item renamed since. The old names can be taken by now, so the result
/// needs keeping apart too.
pub fn give_back(
    ctx: &EditContext<'_>,
    mut writes: Vec<PendingWrite>,
    renamed: &[Renamed],
) -> Result<Vec<PendingWrite>, CoreError> {
    for write in &mut writes {
        let Some(each) = renamed.iter().find(|each| each.id == write.id) else {
            continue;
        };
        if placed(write).is_some_and(|item| item.name == each.to) {
            *write = named(ctx, write, &each.from)?;
        }
    }
    Ok(writes)
}

/// `writes` with a new name for each drive item whose own is taken where it is
/// going, by something there already or by an earlier one of `writes`.
pub fn keep_apart(
    ctx: &EditContext<'_>,
    mut writes: Vec<PendingWrite>,
) -> Result<(Vec<PendingWrite>, Vec<Renamed>), CoreError> {
    let arriving: Vec<Option<Placed>> = writes.iter().map(placed).collect();
    let written: HashSet<String> = writes.iter().map(|write| write.id.clone()).collect();
    // A folder made by these same writes is not in the model yet.
    let shown_in = |folder: Option<&str>| match folder {
        Some(id) if written.contains(id) => id.to_string(),
        id => ctx.model.drive_container(id.unwrap_or_default()),
    };
    let mut taken: HashMap<(bool, String), HashSet<String>> = arriving
        .iter()
        .flatten()
        .map(|item| {
            let place = (item.is_folder, shown_in(item.folder.as_deref()));
            (place, HashSet::new())
        })
        .collect();
    if taken.is_empty() {
        return Ok((writes, Vec::new()));
    }

    let hidden = trash::hidden(ctx.model);
    let files = ctx
        .model
        .drive_files()
        .map(|file| (&file.id, &file.name, Some(file.folder_id.as_str()), false));
    let folders = ctx
        .model
        .drive_folders()
        .map(|folder| (&folder.id, &folder.name, folder.parent_id.as_deref(), true));
    for (id, name, folder, is_folder) in files.chain(folders) {
        if written.contains(id) || hidden.contains(id) {
            continue;
        }
        if let Some(names) = taken.get_mut(&(is_folder, shown_in(folder))) {
            names.insert(name.clone());
        }
    }

    let mut renamed = Vec::new();
    for (write, item) in writes.iter_mut().zip(arriving) {
        let Some(item) = item else { continue };
        let names = taken
            .entry((item.is_folder, shown_in(item.folder.as_deref())))
            .or_default();
        let name = if item.is_folder {
            free(&item.name, &item.name, "", |name| names.contains(name))
        } else {
            free_file_name(&item.name, |name| names.contains(name))
        };
        names.insert(name.clone());
        if name == item.name {
            continue;
        }
        *write = named(ctx, write, &name)?;
        renamed.push(Renamed {
            id: write.id.clone(),
            from: item.name,
            to: name,
        });
    }
    Ok((writes, renamed))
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

    #[test]
    fn a_numbered_name_is_known_from_one_that_only_looks_alike() {
        for (candidate, name, expected) in [
            ("a (2).txt", "a.txt", true),
            ("a (12)", "a", true),
            ("a.txt", "a.txt", false),
            ("a ().txt", "a.txt", false),
            ("a (b).txt", "a.txt", false),
            ("a (2).pdf", "a.txt", false),
            ("ab (2).txt", "a.txt", false),
        ] {
            assert_eq!(is_numbered(candidate, name), expected, "{candidate}");
        }
    }
}
