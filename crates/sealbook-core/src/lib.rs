//! Sealbook's client decisions, with no I/O and nothing async.
//!
//! Everything that decides what goes to the server and what is accepted back
//! lives here, so that every client behaving the same is a property of the
//! build rather than of review. The hosts keep transport, persistence and UI:
//! `sealbook-client` wraps this in `reqwest` for the CLI and, through
//! `sealbook-vault`, the desktop app; `sealbook-android` hands it to Kotlin over
//! uniffi.
//!
//! Two rules hold for every function added here. It is a pure function of its
//! inputs, which means no clock and no network. And it is wire-identical to the
//! implementation it replaces: the protocol generation stays
//! [`PROTOCOL_VERSION`].
//!
//! Randomness is the one exception, confined to [`new_device`],
//! [`new_registration`], [`attachment_plan`], the object id a new device label
//! takes and the key wraps the auth bodies
//! build: each returns what it drew for the host to persist. It lives here
//! rather than in each binding crate because three copies of "what a new device
//! is" is how two hosts came to choose the collection id and one did not.

mod account_export;
mod attachments;
mod auth;
mod batch;
mod bookmark_file;
mod bookmarks;
mod calendars;
mod chat_archive;
mod chat_import;
mod chat_thread;
mod contact_dates;
mod contact_json;
mod contact_match;
mod contact_merge;
mod contact_profile;
mod contact_search;
mod contacts;
mod csv;
mod devices;
mod drive;
mod drive_names;
mod error;
mod file_kinds;
mod flush;
mod html;
mod http;
mod ics;
mod manifest;
pub mod markdown;
mod merge;
mod messages;
mod notes;
mod notes_file;
mod offline;
mod order;
mod pairing;
mod payload;
mod phrase_check;
mod recurrence;
mod roster;
mod rotation;
pub mod schema;
mod settings;
mod state;
#[cfg(feature = "strength")]
pub mod strength;
mod sync;
mod task_rules;
mod tasks;
mod trash;
mod tree;
pub use trash::{
    trash_expired, trash_hidden, trash_node, trash_purge_plan, trash_restore_plan,
    trash_restore_write, trash_roots, trash_write, TrashNode, TrashRehome, TrashRoot,
    CONTACT_TRASHED_AT_PROP, TRASHED_AT_KEY, TRASH_RETENTION_DAYS,
};
pub use tree::{
    ancestor_ids, flagged_with_descendants, may_reparent, resolved_parents, subtree_ids,
};
mod vault_search;
mod vcard;

// uniffi's scaffolding and custom types have to sit in the crate root.
#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

#[cfg(feature = "uniffi")]
use uuid::Uuid;

#[cfg(feature = "uniffi")]
uniffi::custom_type!(Uuid, String, {
    remote,
    lower: |id| id.to_string(),
    try_lift: |s| Ok(s.parse::<Uuid>()?),
});

pub use account_export::{
    account_export_filename, account_export_parse, account_export_write, CoreAccountImport,
    CoreExportAccount, CoreExportObject,
};
pub use attachments::{
    attachment_challenge_request, attachment_chunk_digest, attachment_chunk_nonce,
    attachment_chunk_path, attachment_commit_accept, attachment_commit_request,
    attachment_content_hash, attachment_create_accept, attachment_create_request,
    attachment_create_resumed, attachment_delete_request, attachment_limits,
    attachment_meta_accept, attachment_meta_request, attachment_plan, attachment_ranges,
    attachment_read_len, attachment_received_chunks, attachment_references,
    attachment_upload_header, attachment_upload_secret, attachment_usage_accept,
    attachment_usage_request, attachment_verify, file_attachment_plan, open_attachment_chunk,
    seal_attachment_chunk, sweep_orphans, sweep_page, sweep_request, sweep_start, AttachmentLimits,
    AttachmentPlan, AttachmentReferences, AttachmentRefusal, AttachmentRow, ChunkRange,
    SweepCursor, SweepPage, NONCE_HEADER, ORPHAN_GRACE_SECS,
};
pub use auth::{
    account_challenge_request, change_password_request, change_username_request,
    delete_account_request, login_accept, login_challenge_request, login_finish_request,
    login_start_request, new_device, new_registration, normalize_phrase, normalize_username,
    opaque_login_start, opaque_register_start, opaque_register_upload,
    password_change_start_accept, password_change_start_request, recover_accept,
    recover_finish_request, recover_start_accept, recover_start_request, register_accept,
    register_finish_request, register_start_accept, register_start_request, AuthRefusal,
    AuthRequest, CoreDeviceSecrets, CoreRotationOwed, LoggedIn, LoginStarting, OpaqueStart,
    PasswordChange, PasswordChangeStarted, RecoverStarted, Recovering, RegisterIdentity,
    Registering,
};
pub use batch::write_batches;
pub use bookmark_file::{
    bookmark_export, bookmark_export_html, bookmark_import, bookmark_import_folders,
    bookmark_import_plan, bookmark_import_with_folder, CoreBookmarkImport,
    CoreBookmarkImportOptions, CoreBookmarkImportPlan, CoreFolderAction, CoreFolderRule,
    CoreImportFolder, CoreImportedBookmark, CoreNewBookmarkCollection, BOOKMARK_EXPORT_TYPE,
    BOOKMARK_EXPORT_VERSION, BOOKMARK_NOT_JSON, BOOKMARK_UNRECOGNISED, LEGACY_BOOKMARK_EXPORT_TYPE,
};
pub use bookmarks::{
    bookmark_collection_name_by_id, bookmark_collection_parse, bookmark_collection_tone,
    bookmark_collection_write, bookmark_parse, bookmark_write, default_bookmark_collection_id,
    is_web_url, normalize_tags, normalize_url, resolve_collection_id, CoreBookmark,
    CoreBookmarkCollection, CoreBookmarkCollectionDraft, CoreBookmarkDraft,
    BOOKMARK_COLLECTION_CONTENT_TYPE, BOOKMARK_COLLECTION_KEYS, BOOKMARK_CONTENT_TYPE,
    BOOKMARK_KEYS, BOOKMARK_URL_SCHEME, DEFAULT_BOOKMARK_COLLECTION_NAME, MAX_BOOKMARK_TAGS,
    UNREADABLE_BOOKMARK_TITLE, UNTITLED_BOOKMARK_TITLE, UNTITLED_COLLECTION_NAME,
};
pub use calendars::{
    alert_label, alert_presets, alert_retimed, calendar_name_by_id, calendar_parse, calendar_write,
    default_calendar_id, event_parse, event_write, CoreCalendar, CoreCalendarDraft,
    CoreCalendarEvent, CoreCalendarEventDraft, CoreEventAlert, CoreNthWeekday, CoreRecurrence,
    CoreRecurrenceFrequency, CALENDAR_CONTENT_TYPE, CALENDAR_EVENT_CONTENT_TYPE,
    CALENDAR_EVENT_KEYS, CALENDAR_KEYS, DEFAULT_CALENDAR_COLOR, DEFAULT_CALENDAR_NAME,
    MAX_ALERT_MINUTES_BEFORE, MAX_EVENT_ALERTS, MIN_ALERT_MINUTES_BEFORE, UNTITLED_CALENDAR_NAME,
    UNTITLED_EVENT_TITLE,
};
pub use chat_archive::{
    chat_collection_parse, chat_collection_write, chat_conversation_parse, chat_conversation_write,
    chat_media_root_id, chat_media_tree, chat_part_page_start, chat_part_parse, chat_part_without,
    chat_part_write, chat_platform_value, chat_thread_order, chat_transcript_parse,
    chat_transcript_write, default_chat_collection_id, CoreChatCollection, CoreChatCollectionDraft,
    CoreChatConversation, CoreChatConversationDraft, CoreChatMedia, CoreChatMediaFile,
    CoreChatMediaFolder, CoreChatMessage, CoreChatMessageKind, CoreChatPart, CoreChatPartDraft,
    CoreChatParticipant, CoreChatRow, CoreChatSource, CHAT_COLLECTION_CONTENT_TYPE,
    CHAT_COLLECTION_KEYS, CHAT_CONVERSATION_CONTENT_TYPE, CHAT_CONVERSATION_KEYS,
    CHAT_MEDIA_FOLDER_NAME, CHAT_PART_CONTENT_TYPE, CHAT_PART_KEYS, CHAT_PART_MAX_MEDIA,
    CHAT_PART_MAX_MESSAGES, CHAT_PART_MAX_TRANSCRIPT_BYTES, CHAT_PLATFORMS,
    CHAT_PLATFORM_MAX_CHARS, CHAT_PREVIEW_CHARS, DEFAULT_CHAT_COLLECTION_NAME,
    UNTITLED_CHAT_COLLECTION_NAME, UNTITLED_CONVERSATION_TITLE,
};
pub use chat_import::{
    chat_csv_headers, chat_csv_parse, chat_import_merge, chat_split_parts, instagram_parse,
    sms_conversations, telegram_parse, whatsapp_parse, whatsapp_title, CoreChatCsvMapping,
    CoreChatImport, CoreChatMerge, CoreImportedChat, CoreInstagramThread, CoreSmsMedia,
    CoreSmsMessage, SmsReader, CHAT_IMPORT_MAX_BYTES, CHAT_IMPORT_MAX_MESSAGES,
    CHAT_IMPORT_MAX_PARTICIPANTS, CHAT_IMPORT_MAX_TEXT_BYTES, FORMAT_CSV, FORMAT_INSTAGRAM,
    FORMAT_SMS_BACKUP, FORMAT_TELEGRAM, FORMAT_WHATSAPP,
};
pub use chat_thread::{
    chat_deleted_with, chat_hide_repeats, chat_people_matches, chat_seq_source,
    chat_thread_messages, chat_thread_shown, chat_threads, CoreChatThread,
};
pub use contact_dates::{contact_dates_between, CoreContactDateOccurrence};
pub use contact_match::{chat_contact_matches, CoreContactMatch};
pub use contact_merge::{
    chat_repoint, contact_duplicates, contact_import_matches, contact_merge, contact_repoint,
    relink_payload, CoreDuplicatePair, CoreDuplicateStrength,
};
pub use contact_profile::{
    profile_parse, profile_write, CoreContactProfile, CoreFoodPolarity, CoreProfileCareer,
    CoreProfileCustom, CoreProfileFood, CoreProfileLifeEvent, CoreProfilePerson, CoreProfilePet,
    CoreProfileRelationship,
};
pub use contacts::{
    address_book_name_by_id, address_book_parse, address_book_tone, address_book_write,
    contact_parse, contact_write, default_address_book_id, resolve_address_book_id,
    CoreAddressBook, CoreAddressBookDraft, CoreChannelKind, CoreContact, CoreContactAddress,
    CoreContactChannel, CoreContactDate, CoreContactDateKind, CoreContactDraft, CoreContactSocial,
    CoreContactWork, ADDRESS_BOOK_CONTENT_TYPE, ADDRESS_BOOK_ID_PROP, ADDRESS_BOOK_KEYS,
    CONTACT_ARCHIVED_PROP, CONTACT_ATTACHMENTS_PROP, CONTACT_KEYS, CONTACT_PROFILE_PROP,
    DEFAULT_ADDRESS_BOOK_NAME, DEFAULT_RELATIONSHIP_KIND, JSCONTACT_CONTENT_TYPE,
    MAX_PROFILE_ENTRIES, MAX_PROFILE_TEXT_CHARS, PERIOD_CURRENT_PROP, PERIOD_END_PROP,
    PERIOD_START_PROP, PROFILE_KEYS, UNNAMED_CONTACT_NAME, UNTITLED_ADDRESS_BOOK_NAME,
    WORK_NOTE_PROP,
};
pub use devices::{
    android_model_name, device_default_name, device_entries, device_kind_label,
    device_label_ensure, device_label_parse, device_label_rename, normalize_device_name,
    os_display_name, stale_device_labels, CoreDeviceEntry, CoreDeviceKind, CoreDeviceLabel,
    CoreDeviceLabelObject, DEVICE_KINDS, DEVICE_LABEL_CONTENT_TYPE, DEVICE_LABEL_KEYS,
    MAX_DEVICE_NAME_CHARS, MAX_DEVICE_PLATFORM_CHARS, UNREPORTED_DEVICE_DETAIL,
};
pub use drive::{
    default_drive_folder_id, drive_file_parse, drive_file_write, drive_folder_parse,
    drive_folder_write, resolve_drive_folder_id, CoreDriveFile, CoreDriveFileDraft,
    CoreDriveFolder, CoreDriveFolderDraft, DEFAULT_DRIVE_FOLDER_NAME, DRIVE_FILE_CONTENT_TYPE,
    DRIVE_FILE_KEYS, DRIVE_FOLDER_CONTENT_TYPE, DRIVE_FOLDER_KEYS, UNREADABLE_FILE_NAME,
    UNTITLED_FILE_NAME, UNTITLED_FOLDER_NAME,
};
pub use drive_names::{
    drive_give_back, drive_keep_apart, free_file_name, is_numbered_file_name, safe_file_name,
    CoreDriveName, CoreDriveRename,
};
pub use error::CoreError;
pub use file_kinds::{file_kind_label, file_opens_as_program, file_runs_programs};
pub use flush::{
    flush_batch_len, flush_failure, flush_plan, write_guard, FlushDrop, FlushFailure, FlushGuard,
    FlushPlan, FlushWrite,
};
pub use http::{Header, HttpRequest, HttpResponse, Method, Step};
pub use ics::{
    ics_fold, ics_parse, ics_rrule, ics_stamp, ics_write, CoreIcsEvent, CoreIcsExportEvent,
    CoreIcsImport, CoreIcsSkipped,
};
pub use manifest::{
    accept_manifest_seq, core_entries, manifest_accept, manifest_apply, manifest_buckets_accept,
    manifest_buckets_from_whole, manifest_buckets_request, manifest_entry_for, manifest_request,
    manifest_sign, manifest_sign_root, manifest_signer, manifest_verify, wire_entries,
    AppliedManifest, BucketedManifest, BucketsOutcome, CoreManifestEntry, ManifestContext,
    ManifestOutcome, ManifestPlan, ManifestSigner, SignedManifest,
};
pub use notes::{
    default_notebook_id, note_parse, note_write, notebook_name_by_id, notebook_parse,
    notebook_tone, notebook_write, resolve_notebook_id, CoreNote, CoreNoteAttachment,
    CoreNoteDraft, CoreNotebook, DEFAULT_NOTEBOOK_NAME, NOTEBOOK_CONTENT_TYPE, NOTEBOOK_KEYS,
    NOTE_CONTENT_TYPE, NOTE_KEYS, UNREADABLE_NOTE_TITLE, UNTITLED_NOTEBOOK_NAME,
    UNTITLED_NOTE_TITLE,
};
pub use pairing::{
    pair_approve, pair_approve_path, pair_approve_poll, pair_cancel_path, pair_confirm,
    pair_confirm_path, pair_confirm_with_rng, pair_finish, pair_join_accept, pair_join_poll,
    pair_lookup_path, pair_path, pair_preview, pair_respond, pair_respond_path,
    pair_respond_with_rng, pair_start, pair_start_with_rng, CorePairPreview, CorePairResponse,
    PairApproval, PairApprovePoll, PairJoinPoll, PairJoined, PairRefusal, PairResponded,
    PairStarted, PAIR_DESCRIPTION_MAX, PAIR_POLL_INTERVAL_MS,
};
pub use payload::{
    container_key, payload_kind, upgrade as payload_upgrade, write_payload, CorePayloadKind,
    CARD_SCHEMA_PROP,
};
pub use recurrence::{is_calendar_day, recurrence_days, recurrence_next};
pub use roster::{
    pin_roster, read_roster, roster_accept, roster_accept_key, roster_accept_sealed,
    roster_answers_for, roster_request, CoreDevice, CoreRoster, CoreRosterPin, CoreRosterSigner,
    RosterContext, VerifiedRoster,
};
pub use rotation::{
    reseal_row, reseal_row_upgrading, rotation_entries, rotation_plan, rotation_recipients,
    rotation_wraps, rotation_wraps_typed, CoreKeyWrap, CoreResealed, CoreRotationWraps, ResealRow,
    RotationPlan, RotationRefusal, RotationState, RotationWraps,
};
/// What a pairing QR code's text starts with, for a host that reads one.
pub use sealbook_crypto::PAIR_QR_PREFIX;
pub use settings::{
    can_disable_feature, default_account_settings, normalize_accent, normalize_contact_mode,
    normalize_display_name, settings_parse, settings_with_feature, settings_write,
    CoreAccountSettings, CoreAccountSettingsDraft, CoreFeatureFlag, ACCENTS,
    ACCOUNT_SETTINGS_CONTENT_TYPE, ACCOUNT_SETTINGS_ID, ACCOUNT_SETTINGS_KEYS, CONTACT_MODES,
    DEFAULT_ACCENT, DEFAULT_CONTACT_MODE, FEATURES, LEGACY_ACCOUNT_SETTINGS_ID,
    MAX_DISPLAY_NAME_CHARS,
};
pub use state::{CoreDeviceState, CoreSession};
pub use sync::{
    changes_page_read, changes_request, check_rows_against_entries, latest_revisions, open_row,
    open_stored, require_key_epoch, unreadable_rows, walk_page, walk_start, ChangesPage,
    CoreSealedRow, RowOutcome, RowRef, RowsCheck, StoredRow, UnreadableReason, WalkCursor,
    WalkOutcome, WalkStep, CHANGES_PAGE_LIMIT, SYNC_RESTART_LIMIT,
};
pub use task_rules::{
    order_tasks, task_agenda, task_can_move, task_complete, task_export, task_import,
    task_list_can_move, task_list_move_plan, task_list_remove_plan, task_move_plan,
    task_relist_plan, task_remove_plan, task_reopen, task_subtree, CoreImportedTask,
    CoreTaskAgenda, CoreTaskAgendaItem, CoreTaskClock, CoreTaskCompletion, CoreTaskImport,
    CoreTaskListWrite, CoreTaskOrderItem, CoreTaskPlan, CoreTaskWrite,
    DEFAULT_TASK_LIST_REMOVE_REFUSAL, LEGACY_TASK_EXPORT_TYPE, TASK_EXPORT_TYPE,
    TASK_EXPORT_VERSION, TASK_IMPORT_REFUSAL, TASK_LIST_MOVE_REFUSAL, TASK_MOVE_REFUSAL,
};
pub use tasks::{
    default_task_list_id, normalize_due_date, resolve_task_list_id, task_list_name_by_id,
    task_list_parse, task_list_tone, task_list_write, task_parse, task_write, CoreTask,
    CoreTaskDraft, CoreTaskList, CoreTaskListDraft, DEFAULT_TASK_LIST_NAME, MAX_TASK_COMPLETIONS,
    TASK_CONTENT_TYPE, TASK_KEYS, TASK_LIST_CONTENT_TYPE, TASK_LIST_KEYS, UNREADABLE_TASK_TITLE,
    UNTITLED_TASK_LIST_NAME, UNTITLED_TASK_TITLE,
};

pub use contact_json::{contacts_import, json_import, CoreContactFile};
pub use contact_search::{ContactIndex, CoreBookName, CoreContactSource};
pub use csv::{csv_import, csv_parse, csv_rows, csv_write};
pub use markdown::repair_pipe_tables;
pub use merge::{conflict_copy, conflict_copy_id, merge_payload, MergeOutcome};
pub use messages::{
    attachment_message, auth_message, collection_busy_message, conflict_copy_title, error_message,
    key_mismatch_message, legacy_key_material_message, offline_conflict_message,
    offline_delete_kept_message, offline_overwrote_message, offline_restored_message, pair_message,
    recovery_pending_message, roster_too_old_message, rotation_message, upgrade_pending_message,
    wrong_collection_key_message,
};
pub use notes_file::{
    notes_import, notes_write_json, notes_write_markdown, CoreNoteFile, CoreNoteFileEntry,
    CoreNoteSkipped, NOTES_EXPORT_TYPE, NOTES_EXPORT_VERSION,
};
pub use offline::{
    local_vault_apply, local_vault_read, local_vault_write, local_view, outbox_fail, outbox_push,
    outbox_read, outbox_settle, outbox_settle_sent, outbox_write, FailedWrite, LocalObject,
    LocalVault, Outbox, PendingWrite, LOCAL_VAULT_VERSION, OUTBOX_VERSION,
};
pub use order::{
    name_key, order_bookmarks, order_by_name, order_by_recency, order_containers,
    CoreBookmarkOrderItem, CoreBookmarkSort, CoreOrderItem,
};
pub use phrase_check::{
    phrase_check_positions, phrase_word_matches, PHRASE_CHECK_ATTEMPTS, PHRASE_CHECK_WORDS,
};
pub use sealbook_protocol::{PAYLOAD_SCHEMA_VERSION, PROTOCOL_VERSION};
pub use vault_search::{
    CoreSearchContainer, CoreSearchHit, CoreSearchKind, CoreSearchSource, VaultIndex,
};
pub use vcard::{vcard_import, vcard_parse, vcard_write, CoreContactImport, CoreContactSkipped};

/// This core build, for the pinning check each client's build runs.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct CoreBuild {
    pub core_version: String,
    pub protocol_version: String,
    pub payload_schema_version: String,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn core_build() -> CoreBuild {
    CoreBuild {
        core_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: PROTOCOL_VERSION.to_string(),
        payload_schema_version: PAYLOAD_SCHEMA_VERSION.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn state() -> CoreDeviceState {
        CoreDeviceState {
            server: "https://vault.example".into(),
            username: "alice".into(),
            account_id: Uuid::from_u128(1),
            collection_id: Uuid::from_u128(2),
            device_id: Uuid::from_u128(3),
            session_token: None,
            hpke_sk: vec![0; 32],
            mldsa_seed: vec![0; 32],
            ed25519_sk: vec![0; 32],
            manifest_seq: 0,
            roster_seq: 0,
            roster_transcript: Vec::new(),
        }
    }

    #[test]
    fn the_build_reports_the_generation_it_speaks() {
        assert_eq!(core_build().protocol_version, "sealbook-v2");
    }

    #[test]
    fn a_fresh_device_has_no_roster_pin() {
        assert!(state().roster_pin().unwrap().is_none());
    }

    #[test]
    fn a_corrupt_roster_pin_is_an_error_not_an_unpinned_device() {
        let mut state = state();
        state.roster_seq = 4;
        state.roster_transcript = vec![0; 7];
        assert!(matches!(state.roster_pin(), Err(CoreError::Roster { .. })));

        state.roster_seq = 0;
        state.roster_transcript = vec![0; 32];
        assert!(matches!(state.roster_pin(), Err(CoreError::Roster { .. })));
    }

    #[test]
    fn a_pinned_device_carries_its_transcript() {
        let mut state = state();
        state.roster_seq = 9;
        state.roster_transcript = vec![7; 32];
        let pin = state.roster_pin().unwrap().expect("pinned");
        assert_eq!(pin.roster_seq, 9);
        assert_eq!(pin.transcript, [7u8; 32]);
    }

    #[test]
    fn persisted_state_round_trips_through_the_fields_the_clients_store() {
        let json = serde_json::to_string(&state()).unwrap();
        let back: CoreDeviceState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.username, "alice");
        assert_eq!(back.manifest_seq, 0);
    }

    #[test]
    fn a_response_header_lookup_ignores_case() {
        let response = HttpResponse {
            status: 200,
            headers: vec![Header {
                name: "X-Sealbook-Nonce".into(),
                value: "abc".into(),
            }],
            body: Vec::new(),
        };
        assert_eq!(response.header("x-sealbook-nonce"), Some("abc"));
    }
}
