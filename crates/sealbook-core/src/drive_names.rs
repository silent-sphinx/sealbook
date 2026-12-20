//! What files and folders in the drive are called.
//!
//! Two files, or two folders, in one drive folder never share a name. Nothing is
//! ever replaced: whatever arrives second gets a number, as a download does on
//! disk. Files and folders are told apart, so a file can share a name with a
//! folder.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::default_drive_folder_id;

/// `name` in two, at the dot that starts its extension. The second half is
/// empty when there is none.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.').filter(|dot| *dot > 0) {
        Some(dot) => name.split_at(dot),
        None => (name, ""),
    }
}

/// A file's `name`, or `name (2)`, `name (3)` and so on when that is taken.
pub fn free_file_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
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

/// Whether `candidate` is what a file's `name` becomes when it is taken.
pub fn is_numbered_file_name(candidate: &str, name: &str) -> bool {
    let (stem, extension) = split_extension(name);
    candidate
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_suffix(extension))
        .and_then(|rest| rest.strip_prefix(" (")?.strip_suffix(')'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// A file or folder as the name rules see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDriveName {
    pub id: String,
    pub name: String,
    /// The folder it is in: a file's `folderId` or a folder's `parentId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub is_folder: bool,
    /// In the trash, by itself or inside something that is, or being deleted. It
    /// takes no name, but a folder still counts as one that exists.
    #[serde(default)]
    pub hidden: bool,
}

/// An item that was given another name because its own was taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDriveRename {
    pub id: String,
    pub from: String,
    pub to: String,
}

/// A new name for each of `arriving` whose own is taken where it is going, by
/// something there already or by an earlier one of `arriving`.
///
/// `drive` is everything the drive holds. What it says of an item that is also
/// `arriving` is out of date, so it is passed over.
pub fn drive_keep_apart(
    drive: &[CoreDriveName],
    arriving: &[CoreDriveName],
) -> Vec<CoreDriveRename> {
    let root = default_drive_folder_id();
    let written: HashSet<&str> = arriving.iter().map(|item| item.id.as_str()).collect();
    let folders: HashSet<&str> = drive
        .iter()
        .filter(|item| item.is_folder)
        .map(|item| item.id.as_str())
        // A folder that arrives with its contents is not in the drive yet.
        .chain(written.iter().copied())
        .collect();
    // A purge can leave an item naming a folder that is gone. It shows at the top.
    let place = |item: &CoreDriveName| {
        let folder = item
            .folder_id
            .as_deref()
            .filter(|id| folders.contains(id))
            .unwrap_or(&root);
        (item.is_folder, folder.to_string())
    };

    let mut taken: HashMap<(bool, String), HashSet<String>> = arriving
        .iter()
        .filter(|item| !item.hidden)
        .map(|item| (place(item), HashSet::new()))
        .collect();
    for item in drive {
        if item.hidden || written.contains(item.id.as_str()) {
            continue;
        }
        if let Some(names) = taken.get_mut(&place(item)) {
            names.insert(item.name.clone());
        }
    }

    let mut renames = Vec::new();
    for item in arriving.iter().filter(|item| !item.hidden) {
        let names = taken.entry(place(item)).or_default();
        let name = if item.is_folder {
            free(&item.name, &item.name, "", |name| names.contains(name))
        } else {
            free_file_name(&item.name, |name| names.contains(name))
        };
        names.insert(name.clone());
        if name != item.name {
            renames.push(CoreDriveRename {
                id: item.id.clone(),
                from: item.name.clone(),
                to: name,
            });
        }
    }
    renames
}

/// The renames that give `items` back the names [`drive_keep_apart`] took away,
/// leaving alone any item renamed since. The old names can be taken by now, so
/// the result needs keeping apart too.
pub fn drive_give_back(
    items: &[CoreDriveName],
    renamed: &[CoreDriveRename],
) -> Vec<CoreDriveRename> {
    items
        .iter()
        .filter(|item| !item.hidden)
        .filter_map(|item| {
            let taken_away = renamed.iter().find(|each| each.id == item.id)?;
            (item.name == taken_away.to).then(|| CoreDriveRename {
                id: item.id.clone(),
                from: taken_away.to.clone(),
                to: taken_away.from.clone(),
            })
        })
        .collect()
}

const MAX_NAME_BYTES: usize = 120;

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// A name that is safe to create as a file on any device, whatever the drive
/// says it is: a single path component, with no separators, `..`, control
/// characters, trailing dots or spaces, or Windows device names, and a bounded
/// length that keeps the extension.
///
/// The right-to-left override characters are removed too, since a file shown as
/// `photo<RLO>gpj.exe` reads as a JPEG.
pub fn safe_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                || is_bidi_control(c)
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let mut name = if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned.to_string()
    };
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        name.insert(0, '_');
    }
    shorten(&name, MAX_NAME_BYTES)
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// `name` cut to `max` bytes on a character boundary, keeping a short extension.
fn shorten(name: &str, max: usize) -> String {
    if name.len() <= max {
        return name.to_string();
    }
    let extension = name
        .rfind('.')
        .map(|dot| &name[dot..])
        .filter(|extension| extension.len() <= 16)
        .unwrap_or("");
    let mut end = max - extension.len();
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{extension}", &name[..end])
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use std::collections::HashSet;

    use super::{CoreDriveName, CoreDriveRename};

    #[uniffi::export(name = "free_file_name")]
    pub fn free_file_name(name: String, taken: Vec<String>) -> String {
        let taken: HashSet<String> = taken.into_iter().collect();
        super::free_file_name(&name, |name| taken.contains(name))
    }

    #[uniffi::export(name = "is_numbered_file_name")]
    pub fn is_numbered_file_name(candidate: String, name: String) -> bool {
        super::is_numbered_file_name(&candidate, &name)
    }

    #[uniffi::export(name = "drive_keep_apart")]
    pub fn drive_keep_apart(
        drive: Vec<CoreDriveName>,
        arriving: Vec<CoreDriveName>,
    ) -> Vec<CoreDriveRename> {
        super::drive_keep_apart(&drive, &arriving)
    }

    #[uniffi::export(name = "drive_give_back")]
    pub fn drive_give_back(
        items: Vec<CoreDriveName>,
        renamed: Vec<CoreDriveRename>,
    ) -> Vec<CoreDriveRename> {
        super::drive_give_back(&items, &renamed)
    }

    #[uniffi::export(name = "safe_file_name")]
    pub fn safe_file_name(name: String) -> String {
        super::safe_file_name(&name)
    }
}
