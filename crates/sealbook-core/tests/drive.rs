//! How the drive kinds behave under the rules shared with the other kinds. The
//! payloads themselves are covered by `payloads/drive.json`.

use sealbook_core::*;
use serde_json::{json, Value};

const NOW: &str = "2026-12-05T12:00:00Z";

fn file(name: &str, blob: u32) -> String {
    json!({
        "@type": "DriveFile",
        "version": "1.1",
        "name": name,
        "folderId": default_drive_folder_id(),
        "file": {
            "id": format!("00000000-0000-4000-8000-{blob:012}"),
            "filename": name,
            "mimeType": "application/pdf",
            "byteSize": 10,
            "adk": "a2V5",
            "contentHash": "aGFzaA",
            "chunkSize": 4_194_304,
            "chunkCount": 1,
        },
        "updatedAt": NOW,
    })
    .to_string()
}

#[test]
fn two_devices_replacing_a_file_keep_both_contents() {
    let outcome = merge_payload(
        DRIVE_FILE_CONTENT_TYPE,
        Some(&file("report.final.pdf", 1)),
        &file("report.final.pdf", 2),
        &file("report.final.pdf", 3),
        "2026-12-05",
    );
    let MergeOutcome::Conflict { copy, .. } = outcome else {
        panic!("not a conflict: {outcome:?}");
    };
    let copy: Value = serde_json::from_str(&copy).unwrap();
    assert_eq!(copy["name"], "report.final (conflict, 2026-12-05).pdf");
    assert_eq!(copy["file"]["id"], "00000000-0000-4000-8000-000000000002");
}

#[test]
fn trashing_one_of_two_folders_moved_into_each_other_leaves_the_other() {
    let folder = |parent: &str| {
        drive_folder_write(
            &CoreDriveFolderDraft {
                name: "f".into(),
                parent_id: Some(parent.into()),
                ..Default::default()
            },
            NOW,
        )
        .unwrap()
    };
    // Each device moved one folder under the other while offline.
    let (a, b) = (folder("b"), folder("a"));
    let links: Vec<_> = [("a", &a), ("b", &b)]
        .iter()
        .map(|(id, raw)| (id.to_string(), drive_folder_parse(id, raw).parent_id))
        .collect();
    assert!(resolved_parents(&links).values().all(Option::is_none));

    let trashed = trash_write(CorePayloadKind::DriveFolder, &a, NOW).unwrap();
    let nodes = [("a", &trashed), ("b", &b)]
        .map(|(id, raw)| trash_node(id, CorePayloadKind::DriveFolder, raw).unwrap());
    assert_eq!(trash_hidden(&nodes), ["a".to_string()].into());
    assert_eq!(trash_purge_plan(&nodes, &["a".to_string()]), ["a"]);
}

#[test]
fn a_sweep_keeps_both_blobs_of_a_file_and_refuses_one_it_cannot_read() {
    let mut raw: Value = serde_json::from_str(&file("a.jpg", 1)).unwrap();
    raw["preview"] = json!({ "id": "00000000-0000-4000-8000-000000000002", "adk": "a2V5" });
    let found = attachment_references(DRIVE_FILE_CONTENT_TYPE, &raw.to_string());
    assert_eq!(found.ids.len(), 2);
    assert_eq!(found.unread, 0);

    assert_eq!(
        attachment_references(DRIVE_FILE_CONTENT_TYPE, "not json").unread,
        1
    );
}
