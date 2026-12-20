//! The drive folder and drive file payloads.
//!
//! A drive file is a name and a folder around an attachment record: the bytes
//! live on the server as an encrypted blob, and `file` holds what is needed to
//! fetch and verify them. `preview` is a second, much smaller blob for a
//! thumbnail, kept out of the payload so a listing stays small.
//!
//! `modifiedAt` is when the content last changed on the device it came from,
//! where `updatedAt` also moves with a rename.
//!
//! `file`, `preview` and `modifiedAt` are written together. A draft with no
//! `file`, which is what a stored entry this build cannot read parses to, leaves
//! them as stored, so renaming such a file cannot drop the only reference to its
//! bytes.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::notes::{attachment_json, parse_attachment, CoreNoteAttachment};
use crate::payload::{
    as_object, declared_readable, refuse_newer_major, stamp, trimmed, upgraded, write_payload,
};
use crate::{CoreError, CorePayloadKind};
use sealbook_protocol::PAYLOAD_SCHEMA_VERSION;

pub use sealbook_protocol::{
    DEFAULT_DRIVE_FOLDER_NAME, DRIVE_FILE_CONTENT_TYPE, DRIVE_FOLDER_CONTENT_TYPE,
};

pub const UNTITLED_FOLDER_NAME: &str = "Untitled";
pub const UNTITLED_FILE_NAME: &str = "Untitled file";
pub const UNREADABLE_FILE_NAME: &str = "Unreadable file";

pub const DRIVE_FOLDER_KEYS: &[&str] = &[
    "@type",
    "version",
    "name",
    "parentId",
    "color",
    "createdAt",
    "updatedAt",
];

pub const DRIVE_FILE_KEYS: &[&str] = &[
    "@type",
    "version",
    "name",
    "folderId",
    "file",
    "preview",
    "modifiedAt",
    "createdAt",
    "updatedAt",
];

const CONTENT_KEYS: &[&str] = &["file", "preview", "modifiedAt"];

/// The root folder's id, as a string, since that is how every host holds a
/// file's `folderId`.
pub fn default_drive_folder_id() -> String {
    sealbook_protocol::DEFAULT_DRIVE_FOLDER_ID.to_string()
}

/// A file's `folderId`, with a blank or missing one resolved to the root.
pub fn resolve_drive_folder_id(folder_id: Option<String>) -> String {
    folder_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(default_drive_folder_id)
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDriveFolderDraft {
    pub name: String,
    /// `None`, or the root's id, is a top-level folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// The payload this draft came from, when it came from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDriveFolder {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// When it went into the trash: see `crate::trash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<String>,
    /// False when the payload declares a schema major this build does not write.
    pub readable: bool,
    pub raw: String,
}

impl CoreDriveFolder {
    pub fn draft(&self) -> CoreDriveFolderDraft {
        CoreDriveFolderDraft {
            name: self.name.clone(),
            parent_id: self.parent_id.clone(),
            color: self.color.clone(),
            raw: Some(self.raw.clone()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDriveFileDraft {
    pub name: String,
    pub folder_id: String,
    /// `None` keeps the stored `file`, `preview` and `modifiedAt`. A new file needs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<CoreNoteAttachment>,
    /// Written only beside a `file`, where `None` removes the stored one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<CoreNoteAttachment>,
    /// Written only beside a `file`, as `preview` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub modified_at: Option<String>,
    /// The payload this draft came from, when it came from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreDriveFile {
    pub id: String,
    pub name: String,
    pub folder_id: String,
    /// `None` when the stored entry cannot name its bytes in full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<CoreNoteAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<CoreNoteAttachment>,
    /// When the content last changed before it was stored, if that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// When it went into the trash: see `crate::trash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<String>,
    /// False when the payload declares a schema major this build does not write.
    pub readable: bool,
    pub raw: String,
}

impl CoreDriveFile {
    pub fn draft(&self) -> CoreDriveFileDraft {
        CoreDriveFileDraft {
            name: self.name.clone(),
            folder_id: self.folder_id.clone(),
            file: self.file.clone(),
            preview: self.preview.clone(),
            modified_at: self.modified_at.clone(),
            raw: Some(self.raw.clone()),
        }
    }
}

fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

pub fn drive_folder_parse(id: &str, raw: &str) -> CoreDriveFolder {
    let object = upgraded(CorePayloadKind::DriveFolder, as_object(raw));
    let read = |key: &str| object.as_ref().and_then(|object| trimmed(object, key));
    let fallback = if id == default_drive_folder_id() {
        DEFAULT_DRIVE_FOLDER_NAME
    } else {
        UNTITLED_FOLDER_NAME
    };
    CoreDriveFolder {
        id: id.to_string(),
        name: read("name").unwrap_or_else(|| fallback.to_string()),
        parent_id: read("parentId"),
        color: read("color"),
        created_at: read("createdAt"),
        updated_at: read("updatedAt"),
        trashed_at: object.as_ref().and_then(|object| {
            crate::trash::stored_trashed_at(CorePayloadKind::DriveFolder, object)
        }),
        readable: object.as_ref().map(declared_readable).unwrap_or(true),
        raw: raw.to_string(),
    }
}

pub fn drive_folder_write(draft: &CoreDriveFolderDraft, now: &str) -> Result<String, CoreError> {
    refuse_newer_major(draft.raw.as_deref())?;

    let mut fields = Map::new();
    fields.insert("@type".into(), json!("DriveFolder"));
    fields.insert("version".into(), json!(PAYLOAD_SCHEMA_VERSION));
    fields.insert("name".into(), json!(draft.name.trim()));
    if let Some(parent) =
        present(draft.parent_id.as_deref()).filter(|parent| *parent != default_drive_folder_id())
    {
        fields.insert("parentId".into(), json!(parent));
    }
    if let Some(color) = present(draft.color.as_deref()) {
        fields.insert("color".into(), json!(color));
    }
    stamp(&mut fields, draft.raw.as_deref(), now);
    Ok(write_payload(
        draft.raw.as_deref(),
        Value::Object(fields),
        DRIVE_FOLDER_KEYS,
    ))
}

pub fn drive_file_parse(id: &str, raw: &str) -> CoreDriveFile {
    let Some(object) = upgraded(CorePayloadKind::DriveFile, as_object(raw)) else {
        return CoreDriveFile {
            id: id.to_string(),
            name: UNREADABLE_FILE_NAME.to_string(),
            folder_id: default_drive_folder_id(),
            file: None,
            preview: None,
            modified_at: None,
            created_at: None,
            updated_at: None,
            trashed_at: None,
            readable: true,
            raw: raw.to_string(),
        };
    };
    let file = object.get("file").and_then(parse_attachment);
    let name = trimmed(&object, "name")
        .or_else(|| file.as_ref().map(|file| file.filename.clone()))
        .unwrap_or_else(|| UNTITLED_FILE_NAME.to_string());
    CoreDriveFile {
        id: id.to_string(),
        name,
        folder_id: resolve_drive_folder_id(trimmed(&object, "folderId")),
        file,
        preview: object.get("preview").and_then(parse_attachment),
        modified_at: trimmed(&object, "modifiedAt"),
        created_at: trimmed(&object, "createdAt"),
        updated_at: trimmed(&object, "updatedAt"),
        trashed_at: crate::trash::stored_trashed_at(CorePayloadKind::DriveFile, &object),
        readable: declared_readable(&object),
        raw: raw.to_string(),
    }
}

pub fn drive_file_write(draft: &CoreDriveFileDraft, now: &str) -> Result<String, CoreError> {
    refuse_newer_major(draft.raw.as_deref())?;
    let stored_content = draft
        .raw
        .as_deref()
        .and_then(as_object)
        .is_some_and(|stored| stored.contains_key("file"));
    if draft.file.is_none() && !stored_content {
        return Err(CoreError::malformed("a drive file needs its content"));
    }

    let mut fields = Map::new();
    fields.insert("@type".into(), json!("DriveFile"));
    fields.insert("version".into(), json!(PAYLOAD_SCHEMA_VERSION));
    fields.insert("name".into(), json!(draft.name.trim()));
    fields.insert(
        "folderId".into(),
        json!(resolve_drive_folder_id(Some(draft.folder_id.clone()))),
    );
    let mut owned = DRIVE_FILE_KEYS.to_vec();
    match &draft.file {
        Some(file) => {
            fields.insert("file".into(), attachment_json(file));
            if let Some(preview) = &draft.preview {
                fields.insert("preview".into(), attachment_json(preview));
            }
            if let Some(modified) = present(draft.modified_at.as_deref()) {
                fields.insert("modifiedAt".into(), json!(modified));
            }
        }
        None => owned.retain(|key| !CONTENT_KEYS.contains(key)),
    }
    stamp(&mut fields, draft.raw.as_deref(), now);
    Ok(write_payload(
        draft.raw.as_deref(),
        Value::Object(fields),
        &owned,
    ))
}

#[cfg(feature = "uniffi")]
pub mod ffi {
    use super::{CoreDriveFile, CoreDriveFileDraft, CoreDriveFolder, CoreDriveFolderDraft};
    use crate::CoreError;

    #[uniffi::export(name = "drive_folder_keys")]
    pub fn drive_folder_keys() -> Vec<String> {
        super::DRIVE_FOLDER_KEYS
            .iter()
            .map(|key| key.to_string())
            .collect()
    }

    #[uniffi::export(name = "drive_file_keys")]
    pub fn drive_file_keys() -> Vec<String> {
        super::DRIVE_FILE_KEYS
            .iter()
            .map(|key| key.to_string())
            .collect()
    }

    #[uniffi::export(name = "default_drive_folder_id")]
    pub fn default_drive_folder_id() -> String {
        super::default_drive_folder_id()
    }

    #[uniffi::export(name = "resolve_drive_folder_id")]
    pub fn resolve_drive_folder_id(folder_id: Option<String>) -> String {
        super::resolve_drive_folder_id(folder_id)
    }

    #[uniffi::export(name = "drive_folder_parse")]
    pub fn drive_folder_parse(id: String, raw: String) -> CoreDriveFolder {
        super::drive_folder_parse(&id, &raw)
    }

    #[uniffi::export(name = "drive_folder_write")]
    pub fn drive_folder_write(
        draft: CoreDriveFolderDraft,
        now: String,
    ) -> Result<String, CoreError> {
        super::drive_folder_write(&draft, &now)
    }

    #[uniffi::export(name = "drive_file_parse")]
    pub fn drive_file_parse(id: String, raw: String) -> CoreDriveFile {
        super::drive_file_parse(&id, &raw)
    }

    #[uniffi::export(name = "drive_file_write")]
    pub fn drive_file_write(draft: CoreDriveFileDraft, now: String) -> Result<String, CoreError> {
        super::drive_file_write(&draft, &now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-05T12:00:00Z";

    /// The stored entry may be the only reference to the blob, so a build that
    /// cannot read it must not drop it on a rename.
    #[test]
    fn a_rename_keeps_content_this_build_cannot_read() {
        let raw = r#"{"@type":"DriveFile","version":"1.1","name":"a","file":{"id":"x","adk":"k"},"preview":{"id":"y","adk":"k"}}"#;
        let mut draft = drive_file_parse("f", raw).draft();
        assert!(draft.file.is_none());
        draft.name = "b".into();
        let written = as_object(&drive_file_write(&draft, NOW).unwrap()).unwrap();
        assert_eq!(written["name"], "b");
        assert_eq!(written["file"], json!({"id": "x", "adk": "k"}));
        assert_eq!(written["preview"], json!({"id": "y", "adk": "k"}));
    }

    #[test]
    fn a_new_file_with_no_content_is_refused() {
        let draft = CoreDriveFileDraft {
            name: "a".into(),
            ..Default::default()
        };
        assert!(drive_file_write(&draft, NOW).is_err());
    }
}
