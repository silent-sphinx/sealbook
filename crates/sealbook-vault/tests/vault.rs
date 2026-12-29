//! The vault against a real in-process server: every scenario drives a
//! `VaultHandle` the way the desktop does and watches its events.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sealbook_client::{ClientError, JoinPairing, LocalState, PairJoinPoll, SealbookClient};
use sealbook_core::{
    default_chat_collection_id, trash_restore_write, CoreContactDraft, CoreContactProfile,
    CoreDeviceKind, CoreNoteAttachment, CoreNoteDraft, CorePayloadKind, CoreProfilePerson,
    CoreTaskDraft, CoreTaskListDraft, PairRefusal,
};
use sealbook_protocol::DEFAULT_NOTEBOOK_ID;
use sealbook_vault::chats::{self, ChatChoice, ExportFormat, ImportRequest, ReadOptions};
use sealbook_vault::edits::new_id;
use sealbook_vault::store::{self, Identity, Store};
use sealbook_vault::transfers::TransferState;
use sealbook_vault::trash;
use sealbook_vault::{
    AccountEntry, SyncStatus, Timing, VaultConfig, VaultError, VaultEvent, VaultHandle, VaultModel,
};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

const PASSWORD: &str = "correct horse battery";

struct Server {
    base: String,
    db: PathBuf,
    addr: SocketAddr,
    task: Option<tokio::task::JoinHandle<()>>,
    _dir: TempDir,
}

impl Server {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("sealbook.db");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = Self {
            base: format!("http://{addr}"),
            db,
            addr,
            task: None,
            _dir: dir,
        };
        server.serve(listener).await;
        server
    }

    async fn serve(&mut self, listener: tokio::net::TcpListener) {
        let app = sealbook_server::app(self.db.to_str().unwrap())
            .await
            .unwrap();
        self.task = Some(tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        }));
    }

    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    async fn restart(&mut self) {
        self.stop();
        let mut bound = None;
        for _ in 0..50 {
            match tokio::net::TcpListener::bind(self.addr).await {
                Ok(listener) => {
                    bound = Some(listener);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        self.serve(bound.expect("the port frees up")).await;
    }
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<VaultEvent>>>);

impl Events {
    fn sink(&self) -> sealbook_vault::EventSink {
        let events = self.0.clone();
        Arc::new(move |event| events.lock().unwrap().push(event))
    }

    fn any(&self, matches: impl Fn(&VaultEvent) -> bool) -> bool {
        self.0.lock().unwrap().iter().any(matches)
    }

    fn latest_snapshot(&self) -> Option<(Arc<VaultModel>, usize, usize)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|event| match event {
                VaultEvent::Snapshot {
                    model,
                    pending,
                    failed,
                    ..
                } => Some((model.clone(), *pending, *failed)),
                _ => None,
            })
    }

    /// The settings each session started with, checking that they came before
    /// anything that session showed.
    fn settings(&self) -> Vec<Option<Vec<u8>>> {
        let mut started = false;
        let mut found = Vec::new();
        for event in self.0.lock().unwrap().iter() {
            match event {
                VaultEvent::DeviceSettings(bytes) => {
                    started = true;
                    found.push(bytes.clone());
                }
                VaultEvent::Snapshot { .. } => assert!(started),
                VaultEvent::Locked => started = false,
                _ => {}
            }
        }
        found
    }
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn quick() -> Timing {
    Timing {
        debounce: Duration::from_millis(50),
        pending_poll: Duration::from_millis(400),
        idle_poll: Duration::from_millis(400),
    }
}

struct Device {
    handle: VaultHandle,
    events: Events,
    root: TempDir,
    account: AccountEntry,
}

fn spawn_vault(root: &Path, events: &Events) -> VaultHandle {
    spawn_timed_vault(root, events, quick())
}

fn spawn_timed_vault(root: &Path, events: &Events, timing: Timing) -> VaultHandle {
    VaultHandle::spawn(
        VaultConfig {
            data_root: root.to_path_buf(),
            pinned_certificate: sealbook_vault::ServerTrust::default(),
            device_kind: CoreDeviceKind::Unknown,
            device_platform: "test".into(),
            hardware: None,
            timing,
        },
        events.sink(),
    )
}

impl Device {
    async fn adopt(state: LocalState) -> Self {
        Self::adopt_timed(state, quick()).await
    }

    async fn adopt_timed(state: LocalState, timing: Timing) -> Self {
        let root = tempfile::tempdir().unwrap();
        let events = Events::default();
        let handle = spawn_timed_vault(root.path(), &events, timing);
        let account = handle
            .adopt(state, PASSWORD.into())
            .await
            .unwrap()
            .expect("adopt");
        Self {
            handle,
            events,
            root,
            account,
        }
    }

    /// A device whose folder was made before it had signed in, still locked.
    fn saved_early(state: &LocalState) -> Self {
        let root = tempfile::tempdir().unwrap();
        let account = AccountEntry {
            account_id: state.account_id,
            server: state.server.clone(),
            username: state.username.clone(),
        };
        let identity = Identity {
            server: state.server.clone(),
            username: state.username.clone(),
            account_id: state.account_id,
            collection_id: state.collection_id,
            device_id: state.device_id,
        };
        let bytes = serde_json::to_vec(state).unwrap();
        drop(Store::create(root.path(), identity, PASSWORD, &bytes, None).unwrap());
        store::remember_account(root.path(), account.clone()).unwrap();
        let events = Events::default();
        Self {
            handle: spawn_vault(root.path(), &events),
            events,
            root,
            account,
        }
    }

    async fn model(&self) -> Arc<VaultModel> {
        self.handle.model().await.unwrap().expect("unlocked")
    }

    async fn settled(&self) {
        let events = self.events.clone();
        eventually("the outbox to empty and a sync to finish", || {
            events
                .latest_snapshot()
                .is_some_and(|(_, pending, _)| pending == 0)
                && events.any(|event| matches!(event, VaultEvent::Sync(SyncStatus::Synced)))
        })
        .await;
    }
}

async fn register(server: &Server, name: &str) -> (SealbookClient, LocalState) {
    let mut client = SealbookClient::plaintext_http();
    client.register(&server.base, name, PASSWORD).await.unwrap();
    let state = client.state.clone().unwrap();
    (client, state)
}

/// Pairs a second device into the account `owner` holds, and signs it in.
async fn pair(server: &Server, owner: &mut SealbookClient, name: &str) -> SealbookClient {
    let mut joiner = pair_only(server, owner, name).await;
    joiner.login(PASSWORD).await.unwrap();
    joiner
}

/// Pairs a second device that has not signed in, so does not know its account's id.
async fn pair_only(server: &Server, owner: &mut SealbookClient, name: &str) -> SealbookClient {
    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&server.base, name).await.unwrap();
    let response = owner.pair_respond(&pairing.code).await.unwrap();
    assert_eq!(
        joiner
            .pair_join_step(&pairing, "test device")
            .await
            .unwrap(),
        PairJoinPoll::Confirm
    );
    let preview = owner.pair_preview_step(&response).await.unwrap().unwrap();
    owner.pair_approve(&response, &preview).await.unwrap();
    assert_eq!(
        joiner
            .pair_join_step(&pairing, "test device")
            .await
            .unwrap(),
        PairJoinPoll::Ready
    );
    joiner
}

fn contact(name: &str) -> CoreContactDraft {
    CoreContactDraft {
        name: name.into(),
        ..CoreContactDraft::default()
    }
}

fn note(title: &str, body: &str) -> CoreNoteDraft {
    CoreNoteDraft {
        title: title.into(),
        body: body.into(),
        notebook_id: DEFAULT_NOTEBOOK_ID.to_string(),
        ..CoreNoteDraft::default()
    }
}

fn names(model: &VaultModel) -> Vec<String> {
    let mut names: Vec<String> = model.contacts().map(|c| c.name.clone()).collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_account_gets_its_default_containers_and_an_edit_reaches_the_server() {
    let server = Server::start().await;
    let (mut other, state) = register(&server, "alice").await;
    let device = Device::adopt(state).await;

    let id = new_id();
    let edit_id = id.clone();
    device
        .handle
        .edit(move |cx| {
            Ok(vec![cx
                .editor
                .contact(&edit_id, &contact("Ada Lovelace"))?])
        })
        .await
        .unwrap()
        .expect("edit");
    // The edit shows before the server has heard of it.
    assert_eq!(names(&*device.model().await), vec!["Ada Lovelace"]);
    device.settled().await;

    let model = device.model().await;
    assert!(model.address_books().count() >= 1, "default address book");
    assert!(model.calendars().count() >= 1, "default calendar");
    assert!(model.notebooks().count() >= 1, "default notebook");
    assert!(model.task_lists().count() >= 1, "default task list");
    assert!(model.device_labels().count() >= 1, "this device's label");

    let stored = other.list_contacts().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].1.contains("Ada Lovelace"));
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_data_shows_after_a_restart_and_a_wrong_password_is_refused() {
    let server = Server::start().await;
    let (_other, state) = register(&server, "bob").await;
    let first = Device::adopt(state).await;
    let id = new_id();
    first
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("Grace Hopper"))?]))
        .await
        .unwrap()
        .unwrap();
    first.settled().await;
    assert!(!first.handle.check_password("wrong".into()).await.unwrap());
    assert!(first.handle.check_password(PASSWORD.into()).await.unwrap());
    let (root, account) = (first.root, first.account.clone());
    first.handle.shutdown();

    let events = Events::default();
    let second = spawn_vault(root.path(), &events);
    let wrong = second
        .unlock(account.clone(), "not the password".into())
        .await
        .unwrap();
    assert!(matches!(
        wrong,
        Err(VaultError::Store(sealbook_vault::StoreError::WrongPassword))
    ));
    second
        .unlock(account, PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    let model = second.model().await.unwrap().unwrap();
    assert_eq!(names(&model), vec!["Grace Hopper"]);
    second.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn edits_made_while_offline_are_kept_and_flush_when_the_server_is_back() {
    let mut server = Server::start().await;
    let (mut other, state) = register(&server, "carol").await;
    let first = Device::adopt(state).await;
    first.settled().await;
    let (root, account) = (first.root, first.account.clone());
    first.handle.shutdown();

    server.stop();
    let events = Events::default();
    let offline = spawn_vault(root.path(), &events);
    offline
        .unlock(account, PASSWORD.into())
        .await
        .unwrap()
        .expect("an offline unlock works once something is saved");
    let id = new_id();
    offline
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("Written offline"))?]))
        .await
        .unwrap()
        .unwrap();
    eventually("the offline status", || {
        events.any(|event| matches!(event, VaultEvent::Sync(SyncStatus::Offline)))
    })
    .await;
    let (model, pending, _) = events.latest_snapshot().unwrap();
    assert_eq!(names(&model), vec!["Written offline"]);
    assert!(pending >= 1);

    server.restart().await;
    eventually("the queued edit to reach the server", || {
        events
            .latest_snapshot()
            .is_some_and(|(_, pending, _)| pending == 0)
    })
    .await;
    assert_eq!(other.list_contacts().await.unwrap().len(), 1);
    offline.shutdown();
}

/// Quit saves the open note and shuts the vault down without waiting in between.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_still_queued_at_shutdown_is_saved() {
    let mut server = Server::start().await;
    let (_other, state) = register(&server, "quinn").await;
    let first = Device::adopt(state).await;
    first.settled().await;
    server.stop();

    let id = new_id();
    let reply = first
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("Last words"))?]));
    drop(reply);
    let (root, account) = (first.root, first.account.clone());
    first.handle.shutdown();

    let events = Events::default();
    let second = spawn_vault(root.path(), &events);
    second
        .unlock(account, PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    let model = second.model().await.unwrap().unwrap();
    assert_eq!(names(&model), vec!["Last words"]);
    second.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offline_unlock_is_refused_when_nothing_is_saved() {
    let mut server = Server::start().await;
    let (_other, state) = register(&server, "dave").await;
    let account = AccountEntry {
        account_id: state.account_id,
        server: state.server.clone(),
        username: state.username.clone(),
    };
    // A saved account whose vault and outbox are both empty: made, never synced.
    let root = tempfile::tempdir().unwrap();
    {
        let identity = sealbook_vault::store::Identity {
            server: state.server.clone(),
            username: state.username.clone(),
            account_id: state.account_id,
            collection_id: state.collection_id,
            device_id: state.device_id,
        };
        let store = sealbook_vault::store::Store::create(
            root.path(),
            identity,
            PASSWORD,
            &serde_json::to_vec(&state).unwrap(),
            None,
        )
        .unwrap();
        drop(store);
    }
    server.stop();
    let events = Events::default();
    let vault = spawn_vault(root.path(), &events);
    let result = vault.unlock(account, PASSWORD.into()).await.unwrap();
    assert!(
        matches!(result, Err(VaultError::OfflineAndEmpty)),
        "{result:?}"
    );
    vault.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_edits_from_two_devices_merge_or_keep_a_conflicted_copy() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "erin").await;
    let joiner = pair(&server, &mut owner, "erin").await;
    let a = Device::adopt(state).await;
    let b = Device::adopt(joiner.state.clone().unwrap()).await;

    let id = new_id();
    let create_id = id.clone();
    a.handle
        .edit(move |cx| {
            Ok(vec![cx.editor.note(
                &create_id,
                &note("Plan", "line one\nline two\nline three"),
            )?])
        })
        .await
        .unwrap()
        .unwrap();
    a.settled().await;
    let wanted = id.clone();
    let b_model = b.handle.clone();
    eventually("device B to receive the note", || {
        let events = b.events.clone();
        let _ = &b_model;
        events
            .latest_snapshot()
            .is_some_and(|(model, _, _)| model.get(&wanted).is_some())
    })
    .await;

    // Both edit the same line while neither has seen the other's change.
    for (device, body) in [
        (&a, "line one\nA's line two\nline three"),
        (&b, "line one\nB's line two\nline three"),
    ] {
        let id = id.clone();
        let body = body.to_string();
        device
            .handle
            .edit(move |cx| Ok(vec![cx.editor.note(&id, &note("Plan", &body))?]))
            .await
            .unwrap()
            .unwrap();
    }
    eventually("a conflicted copy to appear on both devices", || {
        [&a, &b].iter().all(|device| {
            device
                .events
                .latest_snapshot()
                .is_some_and(|(model, pending, _)| pending == 0 && model.notes().count() == 2)
        })
    })
    .await;
    let bodies: Vec<String> = a.model().await.notes().map(|n| n.body.clone()).collect();
    assert!(bodies.iter().any(|body| body.contains("A's line two")));
    assert!(bodies.iter().any(|body| body.contains("B's line two")));
    assert!(
        a.events.any(|e| matches!(e, VaultEvent::Notice(_)))
            || b.events.any(|e| matches!(e, VaultEvent::Notice(_)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_by_another_device_is_picked_up() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "frank").await;
    let a = Device::adopt(state.clone()).await;
    a.settled().await;

    // The "other device" here is a plain client on the same account, rotating the key.
    let mut other = pair(&server, &mut owner, "frank").await;
    other.rotate(&[]).await.unwrap();
    let id = Uuid::new_v4();
    other
        .put_contact(
            id,
            r#"{"@type":"Card","version":"1.0","name":{"full":"After rotation"}}"#,
        )
        .await
        .unwrap();

    a.handle.sync_now();
    eventually("the contact written under the new key", || {
        a.events
            .latest_snapshot()
            .is_some_and(|(model, _, _)| names(&model) == vec!["After rotation"])
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_revoked_elsewhere_is_signed_out() {
    let server = Server::start().await;
    let (mut owner, _state) = register(&server, "gina").await;
    let joiner = pair(&server, &mut owner, "gina").await;
    let revoked_state = joiner.state.clone().unwrap();
    let device_id = revoked_state.device_id;
    let device = Device::adopt(revoked_state).await;
    device.settled().await;

    owner.revoke_device(device_id).await.unwrap();
    device.handle.sync_now();
    eventually("a sign-in request", || {
        device.events.any(|e| matches!(e, VaultEvent::SignInNeeded))
    })
    .await;
    let outcome = device.handle.reconnect(PASSWORD.into()).await.unwrap();
    assert!(outcome.is_err(), "a revoked device cannot sign back in");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_the_server_refuses_goes_to_the_failed_list() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "hank").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let id = new_id();
    let huge = "x".repeat(9 * 1024 * 1024);
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.note(&id, &note("Too big", &huge))?]))
        .await
        .unwrap()
        .unwrap();
    eventually("the oversized note to be set aside", || {
        device
            .events
            .latest_snapshot()
            .is_some_and(|(_, pending, failed)| pending == 0 && failed == 1)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_row_halts_sync_with_a_manifest_error() {
    let server = Server::start().await;
    let (mut owner, _state) = register(&server, "iris").await;
    let joiner = pair(&server, &mut owner, "iris").await;
    // No idle polling, or the device can read the row before it is tampered with.
    let timing = Timing {
        idle_poll: Duration::from_secs(3600),
        ..quick()
    };
    let device = Device::adopt_timed(joiner.state.clone().unwrap(), timing).await;
    device.settled().await;

    let edited = Uuid::new_v4();
    owner
        .put_contact(
            edited,
            r#"{"@type":"Card","version":"1.0","name":{"full":"One"}}"#,
        )
        .await
        .unwrap();
    owner
        .put_contact(
            edited,
            r#"{"@type":"Card","version":"1.0","name":{"full":"Two"}}"#,
        )
        .await
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", server.db.display()))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE object_revisions SET ciphertext = (SELECT ciphertext FROM object_revisions o
             WHERE o.object_id = object_revisions.object_id ORDER BY o.revision LIMIT 1),
         nonce = (SELECT nonce FROM object_revisions o
             WHERE o.object_id = object_revisions.object_id ORDER BY o.revision LIMIT 1)
         WHERE object_id = ?1 AND revision =
             (SELECT MAX(revision) FROM object_revisions WHERE object_id = ?1)",
    )
    .bind(edited.to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    device.handle.sync_now();
    eventually("sync to halt", || {
        device
            .events
            .any(|e| matches!(e, VaultEvent::Sync(SyncStatus::Halted(_))))
    })
    .await;
    assert!(device.model().await.contacts().all(|c| c.name != "Two"));
}

#[tokio::test(flavor = "multi_thread")]
async fn kept_drafts_survive_a_lock_and_come_back_once() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "drafty").await;
    let device = Device::adopt(state).await;

    device
        .handle
        .save_drafts(b"half a card".to_vec())
        .await
        .unwrap()
        .unwrap();
    device.handle.lock().await.unwrap();
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .unwrap();

    let kept = device.handle.take_drafts().await.unwrap().unwrap();
    assert_eq!(kept.as_deref(), Some(&b"half a card"[..]));
    assert_eq!(device.handle.take_drafts().await.unwrap().unwrap(), None);

    device
        .handle
        .save_drafts(b"again".to_vec())
        .await
        .unwrap()
        .unwrap();
    device
        .handle
        .save_drafts(Vec::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(device.handle.take_drafts().await.unwrap().unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_settings_come_back_with_every_unlock() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "setty").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let save = |bytes: &[u8]| device.handle.save_device_settings(bytes.to_vec());
    let unlock = || {
        device
            .handle
            .unlock(device.account.clone(), PASSWORD.into())
    };

    save(b"first").await.unwrap().unwrap();
    device.handle.lock().await.unwrap();
    assert!(matches!(
        save(b"while locked").await.unwrap(),
        Err(VaultError::NotUnlocked)
    ));
    unlock().await.unwrap().unwrap();
    device.handle.lock().await.unwrap();
    unlock().await.unwrap().unwrap();
    let first = Some(b"first".to_vec());
    assert_eq!(device.events.settings(), [None, first.clone(), first]);
}

#[tokio::test(flavor = "multi_thread")]
async fn damaged_device_settings_are_dropped_and_do_not_stop_an_unlock() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "dent").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    device
        .handle
        .save_device_settings(b"kept".to_vec())
        .await
        .unwrap()
        .unwrap();
    device.handle.lock().await.unwrap();
    let record = device
        .root
        .path()
        .join(device.account.account_id.to_string())
        .join("g0")
        .join(sealbook_vault::store::DEVICE_SETTINGS_RECORD);
    let mut sealed = std::fs::read(&record).unwrap();
    assert!(!sealed.windows(4).any(|part| part == b"kept"));
    *sealed.last_mut().unwrap() ^= 1;
    std::fs::write(&record, sealed).unwrap();

    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(device.events.settings().last(), Some(&None));
    assert!(device
        .events
        .any(|event| matches!(event, VaultEvent::Notice(text) if text.contains("settings"))));
    assert!(!record.exists());
}

fn gate(
    shown: std::sync::mpsc::Sender<String>,
) -> (
    sealbook_vault::PhraseGate,
    tokio::sync::oneshot::Sender<bool>,
) {
    let (verdict, receiver) = tokio::sync::oneshot::channel();
    let gate = sealbook_vault::PhraseGate {
        show: Box::new(move |phrase| {
            let _ = shown.send(phrase.to_string());
        }),
        verdict: receiver,
    };
    (gate, verdict)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_phrase_is_shown_and_waits_for_the_verdict_before_anything_is_posted() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "gated").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (shown, seen) = std::sync::mpsc::channel();
    let (gate, verdict) = gate(shown);
    let change = device
        .handle
        .key_change(sealbook_vault::KeyChange::Confirmed {
            revoke: Vec::new(),
            password: Zeroizing::new(PASSWORD.into()),
            gate,
        });
    // The phrase arrives while the rotation waits, so it cannot have landed.
    let phrase = tokio::task::spawn_blocking(move || seen.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the phrase is shown");
    assert!(phrase.split_whitespace().count() >= 12);
    verdict.send(true).unwrap();
    let done = change.await.unwrap().expect("rotation after the verdict");
    assert_eq!(done.recovery_phrase.unwrap().as_str(), phrase);
}

#[tokio::test(flavor = "multi_thread")]
async fn declining_the_phrase_leaves_the_account_as_it_was() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "declined").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    for decline in [Some(false), None] {
        let (shown, seen) = std::sync::mpsc::channel();
        let (gate, verdict) = gate(shown);
        let change = device
            .handle
            .key_change(sealbook_vault::KeyChange::Confirmed {
                revoke: Vec::new(),
                password: Zeroizing::new(PASSWORD.into()),
                gate,
            });
        tokio::task::spawn_blocking(move || seen.recv_timeout(Duration::from_secs(30)))
            .await
            .unwrap()
            .expect("the phrase is shown");
        match decline {
            Some(answer) => verdict.send(answer).unwrap(),
            // A lock drops the sender.
            None => drop(verdict),
        }
        let error = change.await.unwrap().unwrap_err();
        assert!(
            matches!(error, VaultError::Client(ClientError::Declined)),
            "{error:?}"
        );
    }

    // Still working: an edit goes through and syncs.
    let id = new_id();
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("After"))?]))
        .await
        .unwrap()
        .unwrap();
    device.settled().await;
    assert_eq!(names(&*device.model().await), vec!["After"]);
}

/// Makes every session too old for what the server only takes from a recent login.
async fn age_sessions(server: &Server) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", server.db.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET created_at = created_at - 301")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_open_vault_revokes_a_device() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "longrevoke").await;
    let lost = pair(&server, &mut owner, "longrevoke").await;
    let lost = lost.state.as_ref().unwrap().device_id;
    let device = Device::adopt(state).await;
    device.settled().await;
    age_sessions(&server).await;

    let (shown, _seen) = std::sync::mpsc::channel();
    let (gate, verdict) = gate(shown);
    verdict.send(true).unwrap();
    device
        .handle
        .key_change(sealbook_vault::KeyChange::Confirmed {
            revoke: vec![lost],
            password: Zeroizing::new(PASSWORD.into()),
            gate,
        })
        .await
        .unwrap()
        .expect("revoke");
    let roster = device.handle.devices().await.unwrap().unwrap();
    assert_eq!(roster.devices, vec![roster.current]);
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn writing_the_phrase_down_may_outlast_the_recent_login() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "slowwriter").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (shown, seen) = std::sync::mpsc::channel();
    let (gate, verdict) = gate(shown);
    let change = device
        .handle
        .key_change(sealbook_vault::KeyChange::Confirmed {
            revoke: Vec::new(),
            password: Zeroizing::new(PASSWORD.into()),
            gate,
        });
    tokio::task::spawn_blocking(move || seen.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the phrase is shown");
    age_sessions(&server).await;
    verdict.send(true).unwrap();
    change
        .await
        .unwrap()
        .expect("rotation after a slow verdict");
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rate_limited_sign_in_does_not_waste_a_confirmed_phrase() {
    let server = Server::start().await;
    let (mut other, state) = register(&server, "limited").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (shown, seen) = std::sync::mpsc::channel();
    let (gate, verdict) = gate(shown);
    let change = device
        .handle
        .key_change(sealbook_vault::KeyChange::Confirmed {
            revoke: Vec::new(),
            password: Zeroizing::new(PASSWORD.into()),
            gate,
        });
    tokio::task::spawn_blocking(move || seen.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the phrase is shown");
    let mut limited = false;
    for _ in 0..10 {
        if let Err(error) = other.login(PASSWORD).await {
            assert_eq!(error.http_status(), Some(429), "{error:?}");
            limited = true;
            break;
        }
    }
    assert!(limited, "sign-ins run out");
    verdict.send(true).unwrap();
    change
        .await
        .unwrap()
        .expect("the session from before the phrase is recent enough");
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_is_refused_before_a_new_phrase_is_shown() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "wrongrotate").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (shown, seen) = std::sync::mpsc::channel();
    let (gate, _verdict) = gate(shown);
    let error = device
        .handle
        .key_change(sealbook_vault::KeyChange::Confirmed {
            revoke: Vec::new(),
            password: Zeroizing::new("not the password".into()),
            gate,
        })
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&error, VaultError::Client(client) if client.is_wrong_password()),
        "{error:?}"
    );
    assert!(seen.try_recv().is_err(), "no phrase was shown");
    assert!(!device
        .events
        .any(|event| matches!(event, VaultEvent::SignInNeeded)));
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_open_vault_finishes_an_owed_rotation_and_syncs_again() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "owedopen").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", server.db.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE accounts SET rotation_owed = 'recovery'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    device
        .handle
        .reconnect(PASSWORD.into())
        .await
        .unwrap()
        .expect("sign in");
    let events = device.events.clone();
    eventually("the owed rotation to be reported", || {
        events.any(|event| matches!(event, VaultEvent::RotationOwed { .. }))
    })
    .await;
    age_sessions(&server).await;

    let (shown, _seen) = std::sync::mpsc::channel();
    let (gate, verdict) = gate(shown);
    verdict.send(true).unwrap();
    device
        .handle
        .key_change(sealbook_vault::KeyChange::Confirmed {
            revoke: Vec::new(),
            password: Zeroizing::new(PASSWORD.into()),
            gate,
        })
        .await
        .unwrap()
        .expect("the owed rotation");

    let id = new_id();
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("After"))?]))
        .await
        .unwrap()
        .unwrap();
    eventually("the edit to be sent", || {
        events
            .latest_snapshot()
            .is_some_and(|(model, pending, _)| pending == 0 && names(&model) == ["After"])
    })
    .await;
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_window_cannot_open_an_account_that_is_open() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "june").await;
    let device = Device::adopt(state).await;
    let events = Events::default();
    let second = spawn_vault(device.root.path(), &events);
    let result = second
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap();
    assert!(matches!(
        result,
        Err(VaultError::Store(sealbook_vault::StoreError::Locked))
    ));
    second.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_password_reseals_the_saved_data() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "kim").await;
    let device = Device::adopt(state).await;
    let id = new_id();
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("Before"))?]))
        .await
        .unwrap()
        .unwrap();
    device.settled().await;
    let cert = sealbook_server::tls::generate_self_signed()
        .unwrap()
        .cert_der;
    device
        .handle
        .trust_certificate(Some(cert))
        .await
        .unwrap()
        .unwrap();
    device
        .handle
        .save_device_settings(b"settings".to_vec())
        .await
        .unwrap()
        .unwrap();
    device
        .handle
        .key_change(sealbook_vault::KeyChange::ChangePassword {
            current: Zeroizing::new(PASSWORD.into()),
            new: Zeroizing::new("a different phrase entirely".into()),
        })
        .await
        .unwrap()
        .expect("change password");
    let (root, account) = (device.root, device.account.clone());
    device.handle.shutdown();

    let events = Events::default();
    let reopened = spawn_vault(root.path(), &events);
    assert!(reopened
        .unlock(account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .is_err());
    reopened
        .unlock(account, "a different phrase entirely".into())
        .await
        .unwrap()
        .expect("the new password opens it");
    assert_eq!(
        names(&reopened.model().await.unwrap().unwrap()),
        vec!["Before"]
    );
    assert!(reopened.certificate_pinned().await.unwrap());
    assert_eq!(events.settings(), [Some(b"settings".to_vec())]);
    reopened.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_username_reseals_the_saved_data() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "mona").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    device
        .handle
        .key_change(sealbook_vault::KeyChange::ChangeUsername {
            new: "monica".into(),
            password: Zeroizing::new(PASSWORD.into()),
        })
        .await
        .unwrap()
        .expect("change username");
    let root = device.root;
    device.handle.shutdown();

    let accounts = sealbook_vault::store::read_accounts(root.path());
    assert_eq!(accounts[0].username, "monica");
    let events = Events::default();
    let reopened = spawn_vault(root.path(), &events);
    reopened
        .unlock(accounts[0].clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("opens under the new name");
    eventually("the new name to sign in and sync", || {
        events.any(|event| matches!(event, VaultEvent::Sync(SyncStatus::Synced)))
    })
    .await;
    reopened.shutdown();
}

/// How many sessions the server holds for a device.
async fn sessions(server: &Server, device_id: Uuid) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", server.db.display()))
        .await
        .unwrap();
    let count = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE device_id = ?")
        .bind(device_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_ends_the_current_session_even_when_locked_straight_after() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "leaver").await;
    let device_id = state.device_id;
    let device = Device::adopt(state).await;
    device.settled().await;
    // The sign-in that registered the account, and the vault's own.
    assert_eq!(sessions(&server, device_id).await, 2);

    let ended = device.handle.end_session();
    device.handle.lock().await.unwrap();
    ended.await.unwrap().expect("end the session");

    assert_eq!(sessions(&server, device_id).await, 1);
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn ending_a_session_offline_fails_without_holding_up_the_lock() {
    let mut server = Server::start().await;
    let (_owner, state) = register(&server, "stranded").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    device.handle.lock().await.unwrap();
    // Unlocked again with the server gone, so there is no connection to reuse.
    server.stop();
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock offline");

    let ended = device.handle.end_session();
    device.handle.lock().await.unwrap();
    assert!(matches!(ended.await.unwrap(), Err(VaultError::Client(_))));
    assert!(device.handle.model().await.unwrap().is_none());
    assert!(matches!(
        device.handle.end_session().await.unwrap(),
        Err(VaultError::NotUnlocked)
    ));
    device.handle.shutdown();
}

async fn eventually_sessions(server: &Server, device_id: Uuid, expected: i64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while sessions(server, device_id).await != expected {
        assert!(Instant::now() < deadline, "expected {expected} sessions");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_while_locked_ends_every_session_of_the_device() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "lender").await;
    let other = pair(&server, &mut owner, "lender").await;
    let other_id = other.state.as_ref().unwrap().device_id;
    let device_id = state.device_id;
    let device = Device::adopt(state).await;
    device.settled().await;
    device.handle.lock().await.unwrap();
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    eventually_sessions(&server, device_id, 3).await;
    assert!(matches!(
        device
            .handle
            .end_saved_sessions(device.account.account_id)
            .await
            .unwrap(),
        Err(VaultError::AlreadyUnlocked)
    ));
    device.handle.lock().await.unwrap();

    device
        .handle
        .end_saved_sessions(device.account.account_id)
        .await
        .unwrap()
        .expect("note the sessions to end");

    eventually_sessions(&server, device_id, 0).await;
    assert_eq!(sessions(&server, other_id).await, 1);
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_without_its_id_is_not_saved() {
    let server = Server::start().await;
    let (mut owner, _state) = register(&server, "early").await;
    let mut joiner = pair_only(&server, &mut owner, "early").await;
    let root = tempfile::tempdir().unwrap();
    let handle = spawn_vault(root.path(), &Events::default());

    let refused = handle
        .adopt(joiner.state.clone().unwrap(), PASSWORD.into())
        .await
        .unwrap();
    assert!(matches!(refused, Err(VaultError::NotSignedIn)));
    assert!(store::read_accounts(root.path()).is_empty());
    assert!(!Store::account_dir(root.path(), Uuid::nil()).exists());

    joiner.login(PASSWORD).await.unwrap();
    let account = handle
        .adopt(joiner.state.clone().unwrap(), PASSWORD.into())
        .await
        .unwrap()
        .expect("adopt once signed in");
    assert!(!account.account_id.is_nil());
    handle.shutdown();
}

/// Early versions saved a paired device before its first sign-in, so its folder
/// has the nil id for good.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_an_account_saved_under_the_nil_id_ends_its_sessions() {
    let server = Server::start().await;
    let (mut owner, _state) = register(&server, "joiner").await;
    let state = pair_only(&server, &mut owner, "joiner")
        .await
        .state
        .clone()
        .unwrap();
    let device_id = state.device_id;
    let device = Device::saved_early(&state);
    for _ in 0..2 {
        device
            .handle
            .unlock(device.account.clone(), PASSWORD.into())
            .await
            .unwrap()
            .expect("unlock");
        device.settled().await;
        device.handle.lock().await.unwrap();
    }
    eventually_sessions(&server, device_id, 2).await;

    device
        .handle
        .end_saved_sessions(device.account.account_id)
        .await
        .unwrap()
        .expect("note the sessions to end");

    eventually_sessions(&server, device_id, 0).await;
    assert!(!device
        .events
        .any(|event| matches!(event, VaultEvent::Notice(_))));
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_offline_ends_the_sessions_once_the_server_is_back() {
    let mut server = Server::start().await;
    let (_owner, state) = register(&server, "traveller").await;
    let device_id = state.device_id;
    let device = Device::adopt(state).await;
    device.settled().await;
    device.handle.lock().await.unwrap();
    server.stop();
    assert_eq!(sessions(&server, device_id).await, 2);

    device
        .handle
        .end_saved_sessions(device.account.account_id)
        .await
        .unwrap()
        .expect("note the sessions to end");
    std::fs::remove_dir_all(sealbook_vault::store::Store::account_dir(
        device.root.path(),
        device.account.account_id,
    ))
    .unwrap();
    // Long enough for the first try to have failed.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(sessions(&server, device_id).await, 2);

    server.restart().await;
    eventually_sessions(&server, device_id, 0).await;
    let list = device.root.path().join("ended-sessions.json");
    eventually("the list to be cleared", || !list.exists()).await;
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_overtaken_by_signing_out_is_ended_too() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "hasty").await;
    let device_id = state.device_id;
    let device = Device::adopt(state).await;
    device.settled().await;
    device.handle.lock().await.unwrap();

    // Opens on what is saved, with its sign-in still on the way to the server.
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    device.handle.lock().await.unwrap();
    device
        .handle
        .end_saved_sessions(device.account.account_id)
        .await
        .unwrap()
        .expect("note the sessions to end");

    tokio::time::sleep(Duration::from_secs(2)).await;
    eventually_sessions(&server, device_id, 0).await;
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_still_to_end_are_ended_after_a_restart() {
    let mut server = Server::start().await;
    let (_owner, state) = register(&server, "quitter").await;
    let device_id = state.device_id;
    let device = Device::adopt(state).await;
    device.settled().await;
    device.handle.lock().await.unwrap();
    server.stop();
    device
        .handle
        .end_saved_sessions(device.account.account_id)
        .await
        .unwrap()
        .expect("note the sessions to end");
    device.handle.shutdown();

    server.restart().await;
    assert_eq!(sessions(&server, device_id).await, 2);
    let reopened = spawn_vault(device.root.path(), &Events::default());
    eventually_sessions(&server, device_id, 0).await;
    reopened.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_lists_devices_exports_imports_and_is_deleted() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "nia").await;
    let this_device = state.device_id;
    let device = Device::adopt(state).await;
    let id = new_id();
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("Kept"))?]))
        .await
        .unwrap()
        .unwrap();

    let roster = device.handle.devices().await.unwrap().expect("devices");
    assert_eq!(roster.current, this_device);
    assert!(roster.devices.contains(&this_device));

    // The export sends the waiting edit first, so it is in the file.
    let exported = device
        .handle
        .export_account()
        .await
        .unwrap()
        .expect("export");
    assert_eq!(exported.account.username, "nia");
    let exported = exported.vault;
    assert!(exported
        .objects
        .iter()
        .any(|object| object.payload.contains("Kept")));

    let again = device
        .handle
        .import_account(exported.objects.clone(), false)
        .await
        .unwrap()
        .expect("import");
    assert_eq!(again.imported, 0);
    assert_eq!(again.skipped, exported.objects.len());
    let replaced = device
        .handle
        .import_account(exported.objects.clone(), true)
        .await
        .unwrap()
        .expect("import over");
    assert_eq!(replaced.imported, exported.objects.len());
    let model = device.model().await;
    assert_eq!(names(&model), vec!["Kept"]);

    assert!(device
        .handle
        .delete_account("not the password".into())
        .await
        .unwrap()
        .is_err());
    device
        .handle
        .delete_account(PASSWORD.into())
        .await
        .unwrap()
        .expect("delete");
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_uploaded_attachment_downloads_from_the_cache_and_from_the_server() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "lena").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let data: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let reference = device
        .handle
        .upload_attachment(data.clone())
        .await
        .unwrap()
        .expect("upload");
    assert_eq!(
        device
            .handle
            .attachment(reference.clone())
            .await
            .unwrap()
            .unwrap(),
        data,
        "served from the cache the upload filled"
    );

    // Empty the cache: the next read goes to the server and is checked against the hash.
    let cache_dir =
        sealbook_vault::store::Store::account_dir(device.root.path(), device.account.account_id)
            .join("attachments");
    std::fs::remove_dir_all(&cache_dir).unwrap();
    assert_eq!(
        device.handle.attachment(reference).await.unwrap().unwrap(),
        data
    );
    assert!(cache_dir.exists(), "and the download is cached again");
}

/// A stamp far past the retention period.
const LONG_AGO: &str = "2020-01-01T00:00:00Z";

/// Adds a card and puts it in the trash, stamped `LONG_AGO`.
async fn add_expired_contact(device: &Device, name: &'static str) -> String {
    let id = new_id();
    let add = id.clone();
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&add, &contact(name))?]))
        .await
        .unwrap()
        .unwrap();
    device.settled().await;
    let bin = id.clone();
    device
        .handle
        .edit(move |cx| {
            Ok(trash::trash(&cx.editor, cx.model, &bin, LONG_AGO)?
                .into_iter()
                .collect())
        })
        .await
        .unwrap()
        .unwrap();
    device.settled().await;
    id
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_contact_for_good_unlinks_it_from_other_cards() {
    let server = Server::start().await;
    let (_other, state) = register(&server, "purger").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let gone = add_expired_contact(&device, "Gone").await;
    let friend = new_id();
    {
        let (friend, gone) = (friend.clone(), gone.clone());
        device
            .handle
            .edit(move |cx| {
                let mut linked = contact("Friend");
                linked.profile = Some(CoreContactProfile {
                    family: vec![CoreProfilePerson {
                        name: "Gone".into(),
                        contact_id: Some(gone),
                        ..Default::default()
                    }],
                    ..Default::default()
                });
                Ok(vec![cx.editor.contact(&friend, &linked)?])
            })
            .await
            .unwrap()
            .unwrap();
    }
    device.settled().await;
    {
        let gone = gone.clone();
        device
            .handle
            .edit(move |cx| trash::purge_unlinking(&cx.editor, cx.model, &[gone]))
            .await
            .unwrap()
            .unwrap();
    }
    device.settled().await;

    let model = device.model().await;
    assert!(model.get(&gone).is_none());
    let card = model.contacts().find(|c| c.id == friend).unwrap();
    assert!(card.profile.iter().all(|profile| profile.family.is_empty()));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_deletes_what_has_expired_and_unlinks_deleted_contacts() {
    let server = Server::start().await;
    let (mut other, state) = register(&server, "sweeper").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let gone = add_expired_contact(&device, "Gone").await;
    let (list, task, friend, recent) = (new_id(), new_id(), new_id(), new_id());
    {
        let (list, task, friend, recent, gone) = (
            list.clone(),
            task.clone(),
            friend.clone(),
            recent.clone(),
            gone.clone(),
        );
        device
            .handle
            .edit(move |cx| {
                let mut linked = contact("Friend");
                linked.profile = Some(CoreContactProfile {
                    family: vec![CoreProfilePerson {
                        name: "Gone".into(),
                        contact_id: Some(gone),
                        ..Default::default()
                    }],
                    ..Default::default()
                });
                Ok(vec![
                    cx.editor.task_list(
                        &list,
                        &CoreTaskListDraft {
                            name: "Old".into(),
                            ..Default::default()
                        },
                    )?,
                    cx.editor.task(
                        &task,
                        &CoreTaskDraft {
                            title: "Inside".into(),
                            task_list_id: list.clone(),
                            ..Default::default()
                        },
                    )?,
                    cx.editor.contact(&friend, &linked)?,
                    cx.editor.contact(&recent, &contact("Recent"))?,
                ])
            })
            .await
            .unwrap()
            .unwrap();
    }
    device.settled().await;
    {
        let (list, recent) = (list.clone(), recent.clone());
        device
            .handle
            .edit(move |cx| {
                let mut writes = Vec::new();
                writes.extend(trash::trash(&cx.editor, cx.model, &list, LONG_AGO)?);
                writes.extend(trash::trash(&cx.editor, cx.model, &recent, cx.now)?);
                Ok(writes)
            })
            .await
            .unwrap()
            .unwrap();
    }
    device.settled().await;

    // The list, the task inside it and the one card.
    assert_eq!(device.handle.sweep_trash().await.unwrap().unwrap(), 3);
    device.settled().await;

    let model = device.model().await;
    for id in [&gone, &list, &task] {
        assert!(model.get(id).is_none(), "{id} should be deleted");
    }
    assert!(model.get(&recent).is_some(), "not yet expired");
    let card = model.contacts().find(|c| c.id == friend).unwrap();
    assert!(card.profile.iter().all(|profile| profile.family.is_empty()));

    let stored: Vec<String> = other
        .export_objects()
        .await
        .unwrap()
        .objects
        .into_iter()
        .map(|object| object.id.to_string())
        .collect();
    for id in [&gone, &list, &task] {
        assert!(!stored.contains(id), "{id} should be gone from the server");
    }
    assert!(stored.contains(&recent));
    assert_eq!(device.handle.sweep_trash().await.unwrap().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_keeps_an_item_restored_elsewhere_since_the_last_sync() {
    let server = Server::start().await;
    let (mut other, state) = register(&server, "stale").await;
    // No idle polling, so this device's copy stays behind the server's.
    let timing = Timing {
        idle_poll: Duration::from_secs(3600),
        ..quick()
    };
    let device = Device::adopt_timed(state, timing).await;
    device.settled().await;
    let id = add_expired_contact(&device, "Back again").await;

    let mut object = other
        .export_objects()
        .await
        .unwrap()
        .objects
        .into_iter()
        .find(|object| object.id.to_string() == id)
        .unwrap();
    object.payload = trash_restore_write(CorePayloadKind::Contact, &object.payload, None).unwrap();
    other.import_objects(&[object]).await.unwrap();
    assert!(trash::hidden(&*device.model().await).contains(&id));

    assert_eq!(device.handle.sweep_trash().await.unwrap().unwrap(), 0);
    let model = device.model().await;
    assert!(model.get(&id).is_some());
    assert!(!trash::hidden(&model).contains(&id));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_deletes_nothing_offline() {
    let mut server = Server::start().await;
    let (_, state) = register(&server, "offline-sweep").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let id = add_expired_contact(&device, "Waiting").await;

    server.stop();
    assert!(device.handle.sweep_trash().await.unwrap().is_err());
    assert!(device.model().await.get(&id).is_some());
}

/// Uploads `data` and answers the entry a note would carry for it.
async fn upload_photo(device: &Device, data: Vec<u8>) -> CoreNoteAttachment {
    let uploaded = device
        .handle
        .upload_attachment(data)
        .await
        .unwrap()
        .expect("upload");
    CoreNoteAttachment {
        id: uploaded.attachment_id.to_string(),
        filename: "photo.jpg".into(),
        mime_type: "image/jpeg".into(),
        byte_size: uploaded.byte_size,
        adk: uploaded.key_b64,
        content_hash: uploaded.content_hash_b64,
        chunk_size: uploaded.chunk_size,
        chunk_count: uploaded.chunk_count,
        ..CoreNoteAttachment::default()
    }
}

/// The ids of the attachments the server holds, after making every one older
/// than the grace core gives a fresh upload.
async fn age_attachments(server: &Server) -> Vec<String> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", server.db.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE attachments SET created_at = created_at - ?")
        .bind(3 * 24 * 60 * 60_i64)
        .execute(&pool)
        .await
        .unwrap();
    let mut ids: Vec<String> = sqlx::query_scalar("SELECT attachment_id FROM attachments")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    ids.sort();
    ids
}

async fn stored_attachments(server: &Server) -> Vec<String> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", server.db.display()))
        .await
        .unwrap();
    let mut ids: Vec<String> = sqlx::query_scalar("SELECT attachment_id FROM attachments")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn the_attachment_sweep_deletes_only_unnamed_photos_and_then_waits_a_day() {
    let server = Server::start().await;
    let (_, state) = register(&server, "photo-sweep").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let kept = upload_photo(&device, vec![1; 1000]).await;
    let in_trash = upload_photo(&device, vec![2; 1000]).await;
    let orphan = upload_photo(&device, vec![3; 1000]).await;
    let (shown_id, binned_id) = (new_id(), new_id());
    let (shown, binned) = (shown_id.clone(), binned_id.clone());
    let (kept_entry, trash_entry) = (kept.clone(), in_trash.clone());
    device
        .handle
        .edit(move |cx| {
            let mut first = note("Shown", "");
            first.attachments = vec![kept_entry];
            let mut second = note("Binned", "");
            second.attachments = vec![trash_entry];
            Ok(vec![
                cx.editor.note(&shown, &first)?,
                cx.editor.note(&binned, &second)?,
            ])
        })
        .await
        .unwrap()
        .unwrap();
    device.settled().await;
    let bin = binned_id.clone();
    device
        .handle
        .edit(move |cx| {
            Ok(trash::trash(&cx.editor, cx.model, &bin, LONG_AGO)?
                .into_iter()
                .collect())
        })
        .await
        .unwrap()
        .unwrap();
    device.settled().await;
    assert_eq!(age_attachments(&server).await.len(), 3);

    assert_eq!(
        device.handle.sweep_attachments().await.unwrap().unwrap(),
        Some(1)
    );
    let mut left = vec![kept.id, in_trash.id];
    left.sort();
    assert_eq!(stored_attachments(&server).await, left);
    assert!(!left.contains(&orphan.id));

    // A day has not passed, so nothing is asked of the server.
    upload_photo(&device, vec![4; 1000]).await;
    age_attachments(&server).await;
    assert_eq!(
        device.handle.sweep_attachments().await.unwrap().unwrap(),
        None
    );
    assert_eq!(stored_attachments(&server).await.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_attachment_sweep_deletes_nothing_offline_and_tries_again_once_back() {
    let mut server = Server::start().await;
    let (_, state) = register(&server, "photo-offline").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    upload_photo(&device, vec![5; 1000]).await;
    age_attachments(&server).await;

    server.stop();
    assert!(device.handle.sweep_attachments().await.unwrap().is_err());
    server.restart().await;
    let mut swept = None;
    for _ in 0..50 {
        if let Ok(result) = device.handle.sweep_attachments().await.unwrap() {
            swept = result;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        swept,
        Some(1),
        "the failed try did not count as the day's sweep"
    );
    assert!(stored_attachments(&server).await.is_empty());
}

/// A device asking to join, driven by hand while the vault approves it.
async fn ask_to_join(server: &Server, name: &str) -> (SealbookClient, JoinPairing) {
    let mut joiner = SealbookClient::plaintext_http();
    let pairing = joiner.pair_join(&server.base, name).await.unwrap();
    (joiner, pairing)
}

async fn join_step(joiner: &mut SealbookClient, pairing: &JoinPairing) -> PairJoinPoll {
    joiner.pair_join_step(pairing, "test device").await.unwrap()
}

/// `code` with its last word swapped for another on the list: the server finds
/// the pairing, but the two devices do not agree.
fn mistyped(code: &str) -> String {
    let (rest, last) = code.rsplit_once(' ').unwrap();
    let other = if last == "abandon" {
        "ability"
    } else {
        "abandon"
    };
    format!("{rest} {other}")
}

/// Answers `pairing` and gets as far as the preview.
async fn answer(device: &Device, joiner: &mut SealbookClient, pairing: &JoinPairing) -> Uuid {
    let pair_id = device
        .handle
        .pair_respond(pairing.code.clone())
        .await
        .unwrap()
        .expect("respond");
    assert_eq!(
        device.handle.pair_poll(pair_id).await.unwrap().unwrap(),
        None
    );
    assert_eq!(join_step(joiner, pairing).await, PairJoinPoll::Confirm);
    let request = device.handle.pair_poll(pair_id).await.unwrap().unwrap();
    assert_eq!(request.unwrap().description, "test device");
    pair_id
}

#[tokio::test(flavor = "multi_thread")]
async fn the_vault_adds_a_device() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "adda").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (mut joiner, pairing) = ask_to_join(&server, "adda").await;
    let pair_id = answer(&device, &mut joiner, &pairing).await;
    device
        .handle
        .pair_approve(pair_id)
        .await
        .unwrap()
        .expect("approve");
    assert_eq!(join_step(&mut joiner, &pairing).await, PairJoinPoll::Ready);
    joiner
        .login(PASSWORD)
        .await
        .expect("the new device signs in");
    let joined = joiner.state.as_ref().unwrap().device_id;
    let roster = device.handle.devices().await.unwrap().unwrap();
    assert!(roster.devices.contains(&joined));
    assert!(matches!(
        device.handle.pair_approve(pair_id).await.unwrap(),
        Err(VaultError::PairingGone)
    ));

    // The roster pin the approval moved was saved with the account.
    device.handle.lock().await.unwrap();
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    let roster = device.handle.devices().await.unwrap().unwrap();
    assert!(roster.devices.contains(&joined));
    device.handle.shutdown();
}

/// What a window does with the password it asks for before approving.
#[tokio::test(flavor = "multi_thread")]
async fn signing_in_again_lets_a_long_open_vault_add_a_device() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "longopen").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    age_sessions(&server).await;

    let (mut joiner, pairing) = ask_to_join(&server, "longopen").await;
    let pair_id = answer(&device, &mut joiner, &pairing).await;
    let refused = device.handle.pair_approve(pair_id).await.unwrap();
    assert!(
        matches!(&refused, Err(VaultError::Client(error)) if error.http_status() == Some(401)),
        "{refused:?}"
    );
    device
        .handle
        .reconnect(PASSWORD.into())
        .await
        .unwrap()
        .expect("sign in again");
    device
        .handle
        .pair_approve(pair_id)
        .await
        .unwrap()
        .expect("approve");
    assert_eq!(join_step(&mut joiner, &pairing).await, PairJoinPoll::Ready);
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mistyped_pairing_code_is_refused_and_a_fresh_one_works() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "mistype").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (mut joiner, pairing) = ask_to_join(&server, "mistype").await;
    let pair_id = device
        .handle
        .pair_respond(mistyped(&pairing.code))
        .await
        .unwrap()
        .expect("the server cannot tell yet");
    assert_eq!(
        join_step(&mut joiner, &pairing).await,
        PairJoinPoll::Confirm
    );
    let refused = device.handle.pair_poll(pair_id).await.unwrap();
    assert!(
        matches!(
            refused,
            Err(VaultError::Client(ClientError::Pair(
                PairRefusal::CodeMismatch
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(
        join_step(&mut joiner, &pairing).await,
        PairJoinPoll::Expired
    );

    let (mut joiner, pairing) = ask_to_join(&server, "mistype").await;
    answer(&device, &mut joiner, &pairing).await;
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn text_that_is_not_a_pairing_code_does_not_spend_it() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "typo").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (mut joiner, pairing) = ask_to_join(&server, "typo").await;
    let refused = device
        .handle
        .pair_respond("not a pairing code".into())
        .await
        .unwrap();
    assert!(
        matches!(
            refused,
            Err(VaultError::Client(ClientError::Pair(
                PairRefusal::Code { .. }
            )))
        ),
        "{refused:?}"
    );
    answer(&device, &mut joiner, &pairing).await;
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pairing_can_be_cancelled_and_only_its_preview_approved() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "cancel").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (mut joiner, pairing) = ask_to_join(&server, "cancel").await;
    let pair_id = device
        .handle
        .pair_respond(pairing.code.clone())
        .await
        .unwrap()
        .unwrap();
    // Nothing has been shown yet, and another id never was.
    for id in [pair_id, Uuid::new_v4()] {
        assert!(matches!(
            device.handle.pair_approve(id).await.unwrap(),
            Err(VaultError::PairingGone)
        ));
    }
    device.handle.pair_cancel();
    assert!(matches!(
        device.handle.pair_poll(pair_id).await.unwrap(),
        Err(VaultError::PairingGone)
    ));
    assert_eq!(
        join_step(&mut joiner, &pairing).await,
        PairJoinPoll::Expired
    );
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn locking_drops_a_pairing() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "locker").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let (mut joiner, pairing) = ask_to_join(&server, "locker").await;
    let pair_id = answer(&device, &mut joiner, &pairing).await;
    device.handle.lock().await.unwrap();
    assert!(matches!(
        device.handle.pair_approve(pair_id).await.unwrap(),
        Err(VaultError::NotUnlocked)
    ));
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    assert!(matches!(
        device.handle.pair_approve(pair_id).await.unwrap(),
        Err(VaultError::PairingGone)
    ));
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_for_a_new_device_does_not_sync() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "quiet").await;
    let hour = Duration::from_secs(3600);
    let device = Device::adopt_timed(
        state,
        Timing {
            idle_poll: hour,
            pending_poll: hour,
            ..quick()
        },
    )
    .await;
    device.settled().await;
    let rounds = || {
        let events = device.events.0.lock().unwrap();
        events
            .iter()
            .filter(|event| matches!(event, VaultEvent::Sync(SyncStatus::Syncing)))
            .count()
    };

    let (_joiner, pairing) = ask_to_join(&server, "quiet").await;
    let pair_id = device
        .handle
        .pair_respond(pairing.code.clone())
        .await
        .unwrap()
        .unwrap();
    // The round that follows the answer.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = rounds();
    for _ in 0..5 {
        assert_eq!(
            device.handle.pair_poll(pair_id).await.unwrap().unwrap(),
            None
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(rounds(), before);
    device.handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_certificate_stops_sync_until_it_is_trusted_then_the_session_carries_on() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sealbook.db");
    let first = sealbook_server::tls::generate_self_signed().unwrap();
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(first.server_config.clone());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let app = sealbook_server::app(db.to_str().unwrap()).await.unwrap();
    let served = axum_server::from_tcp_rustls(listener, tls.clone()).unwrap();
    let server = tokio::spawn(async move {
        let _ = served
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await;
    });

    let mut owner = SealbookClient::https(Some(first.cert_der.clone())).unwrap();
    owner.register(&base, "pinned", PASSWORD).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let events = Events::default();
    let trust = sealbook_vault::ServerTrust::new(Some(first.cert_der.clone()));
    let handle = VaultHandle::spawn(
        VaultConfig {
            data_root: root.path().to_path_buf(),
            pinned_certificate: trust.clone(),
            device_kind: CoreDeviceKind::Unknown,
            device_platform: "test".into(),
            hardware: None,
            timing: quick(),
        },
        events.sink(),
    );
    let account = handle
        .adopt(owner.state.clone().unwrap(), PASSWORD.into())
        .await
        .unwrap()
        .expect("adopt");
    eventually("the first sync", || {
        events.any(|e| matches!(e, VaultEvent::Sync(SyncStatus::Synced)))
    })
    .await;
    // Given to the vault, not accepted by a person, so not saved.
    assert!(!handle.certificate_pinned().await.unwrap());
    handle.lock().await.unwrap();

    let second = sealbook_server::tls::generate_self_signed().unwrap();
    tls.reload_from_config(second.server_config.clone());
    events.0.lock().unwrap().clear();
    handle
        .unlock(account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("saved data opens without the server");
    eventually("sync to stop for the certificate", || {
        events.any(|e| matches!(e, VaultEvent::Sync(SyncStatus::Untrusted)))
    })
    .await;
    let id = new_id();
    handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&id, &contact("Waiting"))?]))
        .await
        .unwrap()
        .unwrap();

    events.0.lock().unwrap().clear();
    handle
        .trust_certificate(Some(second.cert_der.clone()))
        .await
        .unwrap()
        .unwrap();
    eventually("the edit to reach the server", || {
        events.any(|e| matches!(e, VaultEvent::Sync(SyncStatus::Synced)))
            && events
                .latest_snapshot()
                .is_some_and(|(_, pending, _)| pending == 0)
    })
    .await;
    assert!(!events.any(|e| matches!(e, VaultEvent::SignInNeeded)));

    let mut reader = SealbookClient::https(Some(second.cert_der.clone())).unwrap();
    reader.state = owner.state.clone();
    reader.login(PASSWORD).await.unwrap();
    let contacts = reader.list_contacts().await.unwrap();
    assert!(contacts.iter().any(|(_, card)| card.contains("Waiting")));

    // The saved pin is enough for the next unlock.
    assert!(handle.certificate_pinned().await.unwrap());
    handle.lock().await.unwrap();
    trust.set(None);
    events.0.lock().unwrap().clear();
    handle
        .unlock(account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    eventually("a sync with the saved pin", || {
        events.any(|e| matches!(e, VaultEvent::Sync(SyncStatus::Synced)))
    })
    .await;

    handle.forget_certificate().await.unwrap().unwrap();
    assert!(!handle.certificate_pinned().await.unwrap());
    handle.lock().await.unwrap();
    trust.set(None);
    events.0.lock().unwrap().clear();
    handle
        .unlock(account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    eventually("sync to stop without a pin", || {
        events.any(|e| matches!(e, VaultEvent::Sync(SyncStatus::Untrusted)))
    })
    .await;

    // An answer given while locked is saved by the unlock.
    handle.lock().await.unwrap();
    trust.accept(Some(second.cert_der.clone()));
    handle
        .unlock(account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    assert!(handle.certificate_pinned().await.unwrap());
    handle.lock().await.unwrap();

    // A pin file that was not sealed by this account is dropped, not trusted.
    let record = root
        .path()
        .join(account.account_id.to_string())
        .join("g0")
        .join("pin.sbx");
    std::fs::write(&record, second.cert_der.as_ref()).unwrap();
    trust.set(None);
    events.0.lock().unwrap().clear();
    handle
        .unlock(account, PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    assert!(!handle.certificate_pinned().await.unwrap());
    assert!(events.any(|e| matches!(e, VaultEvent::Notice(_))));
    assert!(!record.exists());
    server.abort();
}

fn drive_file_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n.wrapping_mul(31) % 253) as u8).collect()
}

fn drive_files(model: &VaultModel) -> Vec<sealbook_core::CoreDriveFile> {
    model.drive_files().cloned().collect()
}

fn upload_request(path: &Path, folder: &str) -> sealbook_vault::transfers::DriveUpload {
    sealbook_vault::transfers::DriveUpload {
        path: path.to_path_buf(),
        folder_id: folder.to_string(),
        name: None,
        mime_type: "application/octet-stream".into(),
        preview: None,
    }
}

fn drive_reference(file: &sealbook_core::CoreDriveFile) -> sealbook_client::UploadedAttachment {
    let entry = file.file.as_ref().expect("a stored file");
    sealbook_client::UploadedAttachment {
        attachment_id: entry.id.parse().unwrap(),
        key_b64: entry.adk.clone(),
        content_hash_b64: entry.content_hash.clone(),
        chunk_size: entry.chunk_size,
        chunk_count: entry.chunk_count,
        byte_size: entry.byte_size,
    }
}

async fn wait_for_drive_files(device: &Device, count: usize) -> Vec<sealbook_core::CoreDriveFile> {
    let events = device.events.clone();
    eventually("the drive files to appear", || {
        events
            .latest_snapshot()
            .is_some_and(|(model, _, _)| model.drive_files().count() == count)
    })
    .await;
    drive_files(&*device.model().await)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_account_has_the_root_drive_folder() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "rootfolder").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let root = sealbook_core::default_drive_folder_id();
    let model = device.model().await;
    assert_eq!(
        model
            .drive_folders()
            .filter(|folder| folder.id == root)
            .count(),
        1
    );
    assert_eq!(model.drive_container("not-a-folder"), root);
    assert_eq!(model.drive_container(&root), root);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_uploaded_file_syncs_to_another_device_and_exports_whole() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "driveuser").await;
    let joiner = pair(&server, &mut owner, "driveuser").await;
    let a = Device::adopt(state).await;
    let b = Device::adopt(joiner.state.clone().unwrap()).await;
    a.settled().await;

    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("report.bin");
    let data = drive_file_bytes(9 * 1024 * 1024 + 17);
    std::fs::write(&path, &data).unwrap();
    let dated = std::time::UNIX_EPOCH + Duration::from_secs(1_562_232_600);
    let source_file = std::fs::File::options().write(true).open(&path).unwrap();
    source_file.set_modified(dated).unwrap();

    let root = sealbook_core::default_drive_folder_id();
    a.handle
        .drive_upload(upload_request(&path, &root))
        .await
        .unwrap()
        .expect("queued");
    let files = wait_for_drive_files(&a, 1).await;
    assert_eq!(files[0].name, "report.bin");
    assert_eq!(files[0].folder_id, root);
    a.settled().await;

    let seen = wait_for_drive_files(&b, 1).await;
    assert_eq!(seen[0].id, files[0].id);
    assert_eq!(seen[0].modified_at.as_deref(), Some("2019-07-04T09:30:00Z"));
    let out = tempfile::tempdir().unwrap();
    let saved = b
        .handle
        .drive_download(
            seen[0].name.clone(),
            drive_reference(&seen[0]),
            sealbook_vault::transfers::DownloadTarget::Export {
                dir: out.path().to_path_buf(),
                modified_at: seen[0].modified_at.clone(),
            },
        )
        .await
        .unwrap()
        .expect("export");
    assert_eq!(std::fs::read(&saved).unwrap(), data);
    let saved_at = std::fs::metadata(&saved).unwrap().modified().unwrap();
    assert_eq!(saved_at, dated);
    let leftovers: Vec<_> = std::fs::read_dir(out.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(leftovers.len(), 1, "no partial file is left: {leftovers:?}");

    // A second export does not replace the first.
    let again = b
        .handle
        .drive_download(
            seen[0].name.clone(),
            drive_reference(&seen[0]),
            sealbook_vault::transfers::DownloadTarget::Export {
                dir: out.path().to_path_buf(),
                modified_at: None,
            },
        )
        .await
        .unwrap()
        .expect("second export");
    assert_ne!(again, saved);

    // Only a sealed copy of the queue is ever kept, and it is gone once done.
    let dir = sealbook_vault::store::Store::account_dir(a.root.path(), a.account.account_id);
    assert!(!dir.join("transfers.sbx").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_download_can_be_tried_again_under_its_id() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "downloadretry").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("a.bin");
    std::fs::write(&path, b"contents").unwrap();
    device
        .handle
        .drive_upload(upload_request(
            &path,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .unwrap();
    let file = wait_for_drive_files(&device, 1).await.remove(0);

    let out = tempfile::tempdir().unwrap();
    let dir = out.path().join("saved");
    std::fs::write(&dir, b"in the way").unwrap();
    let id = Uuid::new_v4();
    let save = || {
        device.handle.drive_download_as(
            id,
            "a.bin".into(),
            drive_reference(&file),
            sealbook_vault::transfers::DownloadTarget::Export {
                dir: dir.clone(),
                modified_at: None,
            },
        )
    };
    let ended = |wanted: fn(&TransferState) -> bool| {
        device.events.any(|event| {
            matches!(event, VaultEvent::Transfer(info) if info.id == id && wanted(&info.state))
        })
    };
    assert!(save().await.unwrap().is_err());
    eventually("the failure to be reported", || {
        ended(|state| matches!(state, TransferState::Failed(_)))
    })
    .await;

    std::fs::remove_file(&dir).unwrap();
    let saved = save().await.unwrap().expect("the second try");
    assert_eq!(std::fs::read(saved).unwrap(), b"contents");
    eventually("the end to be reported", || {
        ended(|state| *state == TransferState::Done)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_cached_chunk_is_refused_and_fetched_again() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "cachetamper").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("a.bin");
    let data = drive_file_bytes(300_000);
    std::fs::write(&path, &data).unwrap();
    device
        .handle
        .drive_upload(upload_request(
            &path,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .unwrap();
    let file = wait_for_drive_files(&device, 1).await.remove(0);
    let out = tempfile::tempdir().unwrap();
    let export = || {
        device.handle.drive_download(
            "a.bin".into(),
            drive_reference(&file),
            sealbook_vault::transfers::DownloadTarget::Export {
                dir: out.path().to_path_buf(),
                modified_at: None,
            },
        )
    };
    let first = export().await.unwrap().expect("first");
    assert_eq!(std::fs::read(first).unwrap(), data);

    let cache =
        sealbook_vault::store::Store::account_dir(device.root.path(), device.account.account_id)
            .join("drive-cache");
    let chunk = std::fs::read_dir(
        std::fs::read_dir(&cache)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
    )
    .unwrap()
    .next()
    .unwrap()
    .unwrap()
    .path();
    let mut bytes = std::fs::read(&chunk).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&chunk, bytes).unwrap();
    let second = export().await.unwrap().expect("second");
    assert_eq!(std::fs::read(second).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_downloaded_file_opens_while_the_server_is_out_of_reach() {
    let mut server = Server::start().await;
    let (_owner, state) = register(&server, "offlineopen").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    // Two chunks, so a file of which only the start was read is not whole.
    let data = drive_file_bytes(5 * 1024 * 1024);
    for (at, name) in ["kept.bin", "started.bin", "away.bin"].iter().enumerate() {
        let path = source.path().join(name);
        std::fs::write(&path, &data).unwrap();
        device
            .handle
            .drive_upload(upload_request(
                &path,
                &sealbook_core::default_drive_folder_id(),
            ))
            .await
            .unwrap()
            .unwrap();
        wait_for_drive_files(&device, at + 1).await;
    }
    let files = wait_for_drive_files(&device, 3).await;
    let reference =
        |name: &str| drive_reference(files.iter().find(|file| file.name == name).expect("listed"));
    let open = |name: &str| {
        device.handle.drive_download(
            name.into(),
            reference(name),
            sealbook_vault::transfers::DownloadTarget::Open,
        )
    };
    assert!(device
        .handle
        .drive_held()
        .await
        .unwrap()
        .unwrap()
        .is_empty());
    open("kept.bin").await.unwrap().expect("open online");
    device
        .handle
        .drive_preview(reference("started.bin"), 10)
        .await
        .unwrap()
        .expect("preview online");

    server.stop();
    let held = device.handle.drive_held().await.unwrap().unwrap();
    let whole = |name: &str| {
        let reference = reference(name);
        held.whole(reference.attachment_id, reference.chunk_count)
    };
    assert!(whole("kept.bin"));
    assert!(!whole("started.bin"));
    assert!(!whole("away.bin"));

    let opened = open("kept.bin").await.unwrap().expect("open offline");
    assert_eq!(std::fs::read(opened).unwrap(), data);
    let start = device
        .handle
        .drive_preview(reference("kept.bin"), 100)
        .await
        .unwrap()
        .expect("preview offline");
    assert_eq!(start, data[..100]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_opened_copy_is_private_and_gone_after_a_lock() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "opencopy").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("..secret.txt");
    std::fs::write(&path, b"hello").unwrap();
    device
        .handle
        .drive_upload(upload_request(
            &path,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .unwrap();
    let file = wait_for_drive_files(&device, 1).await.remove(0);
    let opened = device
        .handle
        .drive_download(
            "../../escape.txt".into(),
            drive_reference(&file),
            sealbook_vault::transfers::DownloadTarget::Open,
        )
        .await
        .unwrap()
        .expect("open");
    let account_dir =
        sealbook_vault::store::Store::account_dir(device.root.path(), device.account.account_id);
    assert!(opened.starts_with(account_dir.join("open")));
    assert_eq!(opened.file_name().unwrap(), "_.._escape.txt");
    assert_eq!(std::fs::read(&opened).unwrap(), b"hello");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&opened), 0o600);
        assert_eq!(mode(opened.parent().unwrap()), 0o700);
    }
    #[cfg(target_os = "macos")]
    {
        let marked = std::process::Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.metadata:com_apple_backup_excludeItem"])
            .arg(account_dir.join("open"))
            .status()
            .unwrap();
        assert!(marked.success(), "the open folder goes into backups");
    }
    device.handle.lock().await.unwrap();
    // The worker wipes on its own thread: wait for it.
    eventually("the open folder to be wiped", || {
        !account_dir.join("open").exists()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn copies_left_open_by_a_crash_go_at_the_next_start() {
    let root = tempfile::tempdir().unwrap();
    let account = root.path().join(Uuid::new_v4().to_string());
    let copy = account.join("open").join("1");
    let other = root.path().join("notes").join("open");
    for dir in [&copy, &other] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("secret.txt"), b"secret").unwrap();
    }
    std::fs::write(account.join("kept"), b"kept").unwrap();

    let _vault = spawn_vault(root.path(), &Events::default());
    eventually("the open folder to be wiped", || {
        !account.join("open").exists()
    })
    .await;
    assert!(account.join("kept").exists());
    assert!(other.join("secret.txt").exists(), "not an account's folder");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_will_not_go_is_tried_again_and_holds_up_no_other() {
    use std::os::unix::fs::PermissionsExt;
    let allow = |dir: &Path, mode| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let root = tempfile::tempdir().unwrap();
    let open = root.path().join(Uuid::new_v4().to_string()).join("open");
    let (stuck, free) = (open.join("1"), open.join("2"));
    for dir in [&stuck, &free] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("secret.txt"), b"secret").unwrap();
    }
    // A folder closed to writing keeps its files, as Windows keeps one in use.
    allow(&stuck, 0o500);

    let _vault = spawn_vault(root.path(), &Events::default());
    eventually("the other copy to be wiped", || !free.exists()).await;
    assert!(stuck.join("secret.txt").exists());
    // One made since, as the next unlock would.
    let newer = open.join("3");
    std::fs::create_dir(&newer).unwrap();
    allow(&stuck, 0o700);
    eventually("the stuck copy to go", || !stuck.exists()).await;
    assert!(newer.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_takes_back_a_part_written_download() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "downloadlock").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("big.bin");
    std::fs::write(&path, drive_file_bytes(13 * 1024 * 1024)).unwrap();
    device
        .handle
        .drive_upload(upload_request(
            &path,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .unwrap();
    let file = wait_for_drive_files(&device, 1).await.remove(0);

    let out = tempfile::tempdir().unwrap();
    let written = || std::fs::read_dir(out.path()).unwrap().count();
    let saved = device.handle.drive_download(
        "big.bin".into(),
        drive_reference(&file),
        sealbook_vault::transfers::DownloadTarget::Export {
            dir: out.path().to_path_buf(),
            modified_at: None,
        },
    );
    eventually("the download to be under way", || written() > 0).await;
    device.handle.lock().await.unwrap();
    assert!(
        !matches!(saved.await, Ok(Ok(_))),
        "the download finished before the lock"
    );
    eventually("the part-written file to go", || written() == 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_cut_short_by_a_lock_finishes_after_the_next_unlock() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "restartdrive").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("big.bin");
    let data = drive_file_bytes(13 * 1024 * 1024);
    std::fs::write(&path, &data).unwrap();
    device
        .handle
        .drive_upload(upload_request(
            &path,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .unwrap();
    device.handle.lock().await.unwrap();
    let dir =
        sealbook_vault::store::Store::account_dir(device.root.path(), device.account.account_id);
    let queued = std::fs::read(dir.join("transfers.sbx")).ok();
    if let Some(sealed) = &queued {
        // The queue holds the file's key and path: neither may be readable.
        let path_text = path.to_string_lossy();
        assert!(!sealed
            .windows(path_text.len())
            .any(|window| window == path_text.as_bytes()));
    }
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    let files = wait_for_drive_files(&device, 1).await;
    assert_eq!(files[0].name, "big.bin");
    let reference = drive_reference(&files[0]);
    let out = tempfile::tempdir().unwrap();
    let saved = device
        .handle
        .drive_download(
            "big.bin".into(),
            reference,
            sealbook_vault::transfers::DownloadTarget::Export {
                dir: out.path().to_path_buf(),
                modified_at: None,
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(std::fs::read(saved).unwrap(), data);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_file_and_a_folder_are_refused_up_front() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "changedfile").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("moving.bin");
    std::fs::write(&path, drive_file_bytes(50_000)).unwrap();
    let missing = source.path().join("nope.bin");
    let error = device
        .handle
        .drive_upload(upload_request(
            &missing,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .expect_err("a missing file is refused up front");
    assert!(matches!(error, VaultError::File(_)), "{error}");
    let error = device
        .handle
        .drive_upload(upload_request(
            source.path(),
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .expect_err("a folder is not a file");
    assert!(matches!(error, VaultError::File(_)), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn small_files_upload_side_by_side_and_large_ones_in_turn() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "sidebyside").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let root = sealbook_core::default_drive_folder_id();
    let mut large = Vec::new();
    for at in 0..8 {
        let path = source.path().join(format!("{at}.bin"));
        let size = if at < 2 { 9 * 1024 * 1024 } else { 20_000 };
        std::fs::write(&path, drive_file_bytes(size)).unwrap();
        let id = device
            .handle
            .drive_upload(upload_request(&path, &root))
            .await
            .unwrap()
            .unwrap();
        if at < 2 {
            large.push(id);
        }
    }
    wait_for_drive_files(&device, 8).await;

    let mut running = std::collections::HashSet::new();
    let mut most = 0;
    for event in device.events.0.lock().unwrap().iter() {
        let VaultEvent::Transfer(info) = event else {
            continue;
        };
        if info.state == TransferState::Running {
            running.insert(info.id);
        } else {
            running.remove(&info.id);
        }
        most = most.max(running.len());
        assert!(
            !large.iter().all(|id| running.contains(id)),
            "two large files ran at once"
        );
    }
    assert_eq!(most, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_every_upload_empties_the_queue_and_leaves_nothing_behind() {
    let server = Server::start().await;
    let (owner, state) = register(&server, "cancelall").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let root = sealbook_core::default_drive_folder_id();
    // Written before any is queued, or the first is sent while the rest are written.
    let paths = ["a.bin", "b.bin", "c.bin"].map(|name| source.path().join(name));
    let bytes = drive_file_bytes(20 * 1024 * 1024);
    for path in &paths {
        std::fs::write(path, &bytes).unwrap();
    }
    let mut ids = Vec::new();
    for path in &paths {
        let id = device
            .handle
            .drive_upload(upload_request(path, &root))
            .await
            .unwrap()
            .unwrap();
        ids.push(id);
    }

    device.handle.drive_cancel_uploads();

    let events = device.events.clone();
    eventually("every upload to be cancelled", || {
        ids.iter().all(|id| {
            events.any(|event| {
                matches!(event, VaultEvent::Transfer(info)
                    if info.id == *id && info.state == sealbook_vault::transfers::TransferState::Cancelled)
            })
        })
    })
    .await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !owner.list_attachments().await.unwrap().is_empty() {
        assert!(Instant::now() < deadline, "a reservation was left behind");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(drive_files(&*device.model().await).is_empty());
}

async fn upload_and_wait(device: &Device, path: &Path) -> sealbook_vault::transfers::TransferState {
    use sealbook_vault::transfers::TransferState;
    let id = device
        .handle
        .drive_upload(upload_request(
            path,
            &sealbook_core::default_drive_folder_id(),
        ))
        .await
        .unwrap()
        .expect("queued");
    finished(device, id, |state| {
        matches!(state, TransferState::Done | TransferState::Skipped)
    })
    .await
}

async fn finished(
    device: &Device,
    id: Uuid,
    wanted: impl Fn(&sealbook_vault::transfers::TransferState) -> bool,
) -> sealbook_vault::transfers::TransferState {
    let events = device.events.clone();
    let mut found = None;
    eventually("the transfer to finish", || {
        found = events
            .0
            .lock()
            .unwrap()
            .iter()
            .find_map(|event| match event {
                VaultEvent::Transfer(info) if info.id == id && wanted(&info.state) => {
                    Some(info.state.clone())
                }
                _ => None,
            });
        found.is_some()
    })
    .await;
    found.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identical_file_in_the_same_folder_is_not_stored_twice() {
    use sealbook_vault::transfers::TransferState;
    let server = Server::start().await;
    let (_owner, state) = register(&server, "dedupedrive").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("big.bin");
    // More than one chunk, so the local hash has to roll up the same way.
    let mut data = drive_file_bytes(9 * 1024 * 1024 + 17);
    std::fs::write(&path, &data).unwrap();

    assert_eq!(upload_and_wait(&device, &path).await, TransferState::Done);
    assert_eq!(
        upload_and_wait(&device, &path).await,
        TransferState::Skipped
    );
    assert_eq!(device.model().await.drive_files().count(), 1);

    *data.last_mut().unwrap() ^= 0xff;
    std::fs::write(&path, &data).unwrap();
    assert_eq!(upload_and_wait(&device, &path).await, TransferState::Done);
    let mut names: Vec<String> = wait_for_drive_files(&device, 2)
        .await
        .into_iter()
        .map(|file| file.name)
        .collect();
    names.sort();
    assert_eq!(names, ["big (2).bin", "big.bin"]);
    assert_eq!(
        upload_and_wait(&device, &path).await,
        TransferState::Skipped,
        "its copy is there under a numbered name"
    );

    let renamed = source.path().join("copy.bin");
    std::fs::write(&renamed, &data).unwrap();
    assert_eq!(
        upload_and_wait(&device, &renamed).await,
        TransferState::Done
    );
    assert_eq!(wait_for_drive_files(&device, 3).await.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_queued_twice_is_stored_once_and_a_trashed_copy_does_not_count() {
    use sealbook_vault::transfers::TransferState;
    let server = Server::start().await;
    let (_owner, state) = register(&server, "dedupequeue").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("a.txt");
    std::fs::write(&path, b"hello").unwrap();

    let root = sealbook_core::default_drive_folder_id();
    let mut ids = Vec::new();
    for _ in 0..2 {
        ids.push(
            device
                .handle
                .drive_upload(upload_request(&path, &root))
                .await
                .unwrap()
                .expect("queued"),
        );
    }
    let ended =
        |state: &TransferState| matches!(state, TransferState::Done | TransferState::Skipped);
    assert_eq!(finished(&device, ids[0], ended).await, TransferState::Done);
    assert_eq!(
        finished(&device, ids[1], ended).await,
        TransferState::Skipped
    );
    let file = wait_for_drive_files(&device, 1).await.remove(0);

    device
        .handle
        .edit(move |ctx| {
            let write = sealbook_vault::trash::trash(&ctx.editor, ctx.model, &file.id, ctx.now)?;
            Ok(write.into_iter().collect())
        })
        .await
        .unwrap()
        .expect("trashed");
    assert_eq!(upload_and_wait(&device, &path).await, TransferState::Done);
}

// ---- message archive ----

fn whatsapp_zip(path: &Path, chat: &str, files: &[(&str, &[u8])]) {
    use std::io::Write;
    let mut writer = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file("_chat.txt", options).unwrap();
    writer.write_all(chat.as_bytes()).unwrap();
    for (name, bytes) in files {
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap();
}

const FIRST_EXPORT: &str = "13/01/2024, 10:00 - Anna: see the lighthouse\n\
    13/01/2024, 10:01 - Bo: IMG-1.jpg (file attached)\n\
    13/01/2024, 10:02 - Anna: gone.jpg (file attached)\n";

fn import_request(path: &Path, into: Option<String>) -> ImportRequest {
    let read = chats::read_export(path, &ReadOptions::default()).unwrap();
    ImportRequest {
        path: path.to_path_buf(),
        options: ReadOptions::default(),
        time_zone: Some("Europe/London".into()),
        chats: read
            .import
            .chats
            .iter()
            .map(|chat| ChatChoice {
                key: chat.key.clone(),
                into: into.clone(),
                ..ChatChoice::default()
            })
            .collect(),
    }
}

async fn import(device: &Device, request: ImportRequest) -> TransferState {
    let id = device
        .handle
        .chat_import(request)
        .await
        .unwrap()
        .expect("queued");
    finished(device, id, |state| {
        !matches!(state, TransferState::Queued | TransferState::Running)
    })
    .await
}

async fn messages_of(device: &Device, conversation: &str) -> Vec<sealbook_core::CoreChatMessage> {
    let model = device.model().await;
    let mut messages = Vec::new();
    for part in model.chat_parts_of(conversation) {
        let transcript = part.transcript.clone().expect("a stored transcript");
        messages.extend(
            device
                .handle
                .chat_transcript(transcript)
                .await
                .unwrap()
                .expect("readable")
                .iter()
                .cloned(),
        );
    }
    messages
}

fn only_chat(model: &VaultModel) -> sealbook_core::CoreChatConversation {
    let chats: Vec<_> = model.chat_conversations().collect();
    assert_eq!(chats.len(), 1);
    chats[0].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_export_fills_older_history_and_missing_files_even_when_renamed() {
    let server = Server::start().await;
    let (_, state) = register(&server, "chattopup").await;
    let a = Device::adopt(state).await;
    a.settled().await;

    let source = tempfile::tempdir().unwrap();
    let first = source.path().join("WhatsApp Chat - Anna.zip");
    let recent = "13/01/2024, 10:00 - Anna: IMG-1.jpg (file attached)\n\
                  13/01/2024, 10:05 - Anna: see the lighthouse\n";
    whatsapp_zip(&first, recent, &[]);
    assert_eq!(
        import(&a, import_request(&first, None)).await,
        TransferState::Done
    );
    let chat = only_chat(&*a.model().await);
    assert_eq!((chat.message_count, chat.media_count), (2, 0));

    let renamed = source.path().join("WhatsApp Chat - Anna Smith.zip");
    let fuller = format!("12/01/2024, 09:00 - Anna: the very start\n{recent}")
        .replace("Anna:", "Anna Smith:");
    let picture = drive_file_bytes(1024);
    whatsapp_zip(&renamed, &fuller, &[("IMG-1.jpg", &picture)]);
    let request = import_request(&renamed, Some(chat.id.clone()));
    assert_eq!(import(&a, request.clone()).await, TransferState::Done);

    let grown = only_chat(&*a.model().await);
    assert_eq!((grown.message_count, grown.media_count), (3, 1));
    assert_eq!(grown.participants.len(), 1);
    assert_eq!(grown.first_at.as_deref(), Some("2024-01-12T09:00:00"));
    assert_eq!(grown.last_preview.as_deref(), Some("see the lighthouse"));
    assert!(chats::matching(&*a.model().await, "whatsapp", &request.chats[0].key).is_some());

    let thread = sealbook_core::chat_thread_order(messages_of(&a, &grown.id).await);
    let shown: Vec<(&str, usize)> = thread
        .iter()
        .map(|message| (message.text.as_str(), message.media.len()))
        .collect();
    assert_eq!(
        shown,
        [("the very start", 0), ("", 1), ("see the lighthouse", 0)]
    );
    let found = a
        .handle
        .chat_search("the".into(), Some(grown.id.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.hits.len(), 2);
    assert_eq!(import(&a, request).await, TransferState::Skipped);
}

fn csv_chat(top: &Path, name: &str, rows: &str, picture: &[u8]) {
    let folder = top.join(name);
    std::fs::create_dir_all(folder.join("media")).unwrap();
    std::fs::write(folder.join("media/a.jpg"), picture).unwrap();
    std::fs::write(
        folder.join("messages.csv"),
        format!("Time,Sender,Text,Conversation,Direction,Media path,Has media\n{rows}"),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_of_csv_chats_keeps_a_thread_and_files_for_each() {
    let server = Server::start().await;
    let (_, state) = register(&server, "chatcsv").await;
    let a = Device::adopt(state).await;
    a.settled().await;

    let source = tempfile::tempdir().unwrap();
    let top = source.path().join("export");
    let rows = "2024-01-13T10:00:00Z,Anna,hello,same,received,,no\n\
                2024-01-13T10:00:05Z,Anna,,same,received,media/a.jpg,yes\n\
                2024-01-13T10:01:00Z,,,same,sent,,yes\n";
    let pictures = [("Anna", 1024), ("Hikers", 2048)];
    for (name, size) in pictures {
        csv_chat(&top, name, rows, &drive_file_bytes(size));
    }
    assert_eq!(
        import(&a, import_request(&top, None)).await,
        TransferState::Done
    );

    let model = a.model().await;
    let mut out = Vec::new();
    for (name, size) in pictures {
        let chat = chats::matching(&model, "csv", name).expect("a thread of its own");
        assert_eq!(chat.title, name);
        assert_eq!((chat.message_count, chat.media_count), (3, 1));
        let messages = messages_of(&a, &chat.id).await;
        let files: Vec<usize> = messages.iter().map(|m| m.media.len()).collect();
        assert_eq!(files, [0, 1, 0]);
        assert_eq!(messages[2].kind, sealbook_core::CoreChatMessageKind::Media);

        let folder = tempfile::tempdir().unwrap();
        let written = a
            .handle
            .chat_export(chat.id.clone(), folder.path().into(), ExportFormat::Csv)
            .await
            .unwrap()
            .expect("export");
        assert_eq!(
            std::fs::read(written.join("media/a.jpg")).unwrap(),
            drive_file_bytes(size)
        );
        let read = chats::read_export(&written, &ReadOptions::default()).unwrap();
        assert_eq!((read.media_found, read.media_missing), (1, 0));
        assert_eq!(read.import.chats[0].title, name);
        out.push(chat.id.clone());
    }

    let more = format!("{rows}2024-01-14T09:00:00Z,Anna,new,same,received,,no\n");
    csv_chat(&top, "Hikers", &more, &drive_file_bytes(2048));
    let mut again = import_request(&top, None);
    for choice in &mut again.chats {
        choice.into = chats::matching(&model, "csv", &choice.key).map(|chat| chat.id.clone());
    }
    assert_eq!(import(&a, again).await, TransferState::Done);
    let model = a.model().await;
    assert_eq!(model.chat_conversations().count(), 2);
    let count = |id: &str| {
        model
            .chat_conversations()
            .find(|chat| chat.id == id)
            .map(|chat| (chat.message_count, chat.media_count))
    };
    assert_eq!(count(&out[0]), Some((3, 1)));
    assert_eq!(count(&out[1]), Some((4, 1)));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_imported_chat_syncs_reads_and_takes_only_new_messages_later() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "chatuser").await;
    let joiner = pair(&server, &mut owner, "chatuser").await;
    let a = Device::adopt(state).await;
    let b = Device::adopt(joiner.state.clone().unwrap()).await;
    a.settled().await;
    // Hosts hand it over at startup, before anything is unlocked.
    a.handle.lock().await.unwrap();
    a.handle.set_thumbnailer(Arc::new(|mime, _| {
        (mime == "image/jpeg").then(|| sealbook_vault::transfers::DrivePreview {
            bytes: b"small".to_vec(),
            mime_type: "image/jpeg".into(),
            width: 1,
            height: 1,
        })
    }));
    a.handle
        .unlock(a.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    a.settled().await;

    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("WhatsApp Chat - Anna.zip");
    let picture = drive_file_bytes(5 * 1024 * 1024 + 3);
    whatsapp_zip(&path, FIRST_EXPORT, &[("IMG-1.jpg", &picture)]);
    assert_eq!(
        import(&a, import_request(&path, None)).await,
        TransferState::Done
    );

    let chat = only_chat(&*a.model().await);
    assert_eq!(chat.title, "Anna");
    assert_eq!((chat.message_count, chat.media_count), (3, 1));
    assert_eq!(chat.time_zone.as_deref(), Some("Europe/London"));
    let messages = messages_of(&a, &chat.id).await;
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[1].media.len(), 1);
    assert!(
        messages[2].media.is_empty(),
        "a file the zip lacks is dropped"
    );
    a.settled().await;

    let events = b.events.clone();
    eventually("the other device to see the chat", || {
        events.latest_snapshot().is_some_and(|(model, _, _)| {
            model.chat_conversations().count() == 1 && model.chat_parts().count() == 1
        })
    })
    .await;
    // Searching one conversation downloads it, unless nobody waits for the answer.
    drop(
        b.handle
            .chat_search("lighthouse".into(), Some(chat.id.clone())),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let all = b
        .handle
        .chat_search("lighthouse".into(), None)
        .await
        .unwrap()
        .unwrap();
    assert!(all.hits.is_empty(), "nothing is downloaded there yet");
    assert_eq!(all.unsearched, std::slice::from_ref(&chat.id));
    assert_eq!(b.handle.chat_prefetch().await.unwrap().unwrap(), 1);
    let all = b
        .handle
        .chat_search("LightHouse".into(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(all.hits.len(), 1);
    assert!(all.unsearched.is_empty());

    let out = tempfile::tempdir().unwrap();
    let folder = b
        .handle
        .chat_export(chat.id.clone(), out.path().into(), ExportFormat::Csv)
        .await
        .unwrap()
        .expect("export");
    let csv = std::fs::read_to_string(folder.join("messages.csv")).unwrap();
    assert!(csv.contains("see the lighthouse") && csv.contains("media/IMG-1.jpg"));
    assert_eq!(
        std::fs::read(folder.join("media/IMG-1.jpg")).unwrap(),
        picture
    );
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 1);
    #[cfg(target_os = "macos")]
    for path in ["", "messages.csv", "media/IMG-1.jpg"] {
        let mark = std::process::Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(folder.join(path))
            .output()
            .unwrap();
        assert!(mark.status.success(), "{path:?} is not marked");
    }

    // The plaintext of a message is nowhere in either device's files.
    for device in [&a, &b] {
        assert!(!any_file_contains(device.root.path(), b"lighthouse"));
    }

    let tree = chats::media_tree(&*a.model().await);
    assert_eq!(tree.len(), 1);
    assert!(tree[0].files[0].media.preview.is_some());

    let later = format!("{FIRST_EXPORT}14/01/2024, 09:00 - Cy: hello\n");
    whatsapp_zip(&path, &later, &[("IMG-1.jpg", &picture)]);
    let model = a.model().await;
    let found = chats::matching(&model, "whatsapp", "Anna").expect("recognised");
    let request = import_request(&path, Some(found.id.clone()));
    assert_eq!(import(&a, request.clone()).await, TransferState::Done);
    let grown = only_chat(&*a.model().await);
    assert_eq!((grown.message_count, grown.media_count), (4, 1));
    assert_eq!(grown.participants.len(), 3);
    let seqs: Vec<u64> = messages_of(&a, &grown.id)
        .await
        .iter()
        .map(|message| message.seq)
        .collect();
    assert_eq!(seqs, [1, 2, 3, 4]);
    assert_eq!(import(&a, request.clone()).await, TransferState::Skipped);

    // A new name and a collection outlast another import of the same thread.
    let collection = new_id();
    let (add, id) = (collection.clone(), grown.id.clone());
    let anna = grown
        .participants
        .iter()
        .find(|person| person.name == "Anna")
        .expect("Anna")
        .id
        .clone();
    a.handle
        .edit(move |cx| {
            let draft = sealbook_core::CoreChatCollectionDraft {
                name: "Family".into(),
                ..Default::default()
            };
            Ok(vec![cx.editor.chat_collection(&add, &draft)?])
        })
        .await
        .unwrap()
        .unwrap();
    let target = collection.clone();
    a.handle
        .edit(move |cx| {
            Ok(
                chats::rename_participant(&cx.editor, cx.model, &id, &anna, "Mum")?
                    .into_iter()
                    .collect(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    let id = grown.id.clone();
    a.handle
        .edit(move |cx| {
            Ok(
                chats::move_to_collection(&cx.editor, cx.model, &id, &target)?
                    .into_iter()
                    .collect(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    let latest = format!("{later}14/01/2024, 09:05 - Anna: on my way\n");
    whatsapp_zip(&path, &latest, &[("IMG-1.jpg", &picture)]);
    assert_eq!(import(&a, request).await, TransferState::Done);
    let filed = only_chat(&*a.model().await);
    assert_eq!(filed.collection_id, collection);
    assert_eq!(filed.participants.len(), 3);
    assert!(filed
        .participants
        .iter()
        .any(|person| person.name == "Anna" && person.shown_name() == "Mum"));

    // Trashing the collection takes the thread out of every live view, and
    // restoring the thread alone puts it in the default one.
    let trashed = collection.clone();
    a.handle
        .edit(move |cx| {
            Ok(trash::trash(&cx.editor, cx.model, &trashed, cx.now)?
                .into_iter()
                .collect())
        })
        .await
        .unwrap()
        .unwrap();
    let model = a.model().await;
    assert!(chats::media_tree(&model).is_empty());
    assert!(chats::matching(&model, "whatsapp", "Anna").is_none());
    let id = filed.id.clone();
    a.handle
        .edit(move |cx| {
            Ok(trash::restore(&cx.editor, cx.model, &id)?
                .into_iter()
                .collect())
        })
        .await
        .unwrap()
        .unwrap();
    let model = a.model().await;
    assert_eq!(
        only_chat(&model).collection_id,
        default_chat_collection_id()
    );
    assert!(model
        .chat_collections()
        .any(|each| each.id == default_chat_collection_id()));
    assert_eq!(chats::media_tree(&model).len(), 1);

    // The sweep keeps everything a part names.
    a.settled().await;
    let stored = age_attachments(&server).await;
    assert_eq!(
        a.handle.sweep_attachments().await.unwrap().unwrap(),
        Some(0)
    );
    assert_eq!(stored_attachments(&server).await, stored);
}

fn any_file_contains(dir: &Path, needle: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            any_file_contains(&path, needle)
        } else {
            std::fs::read(path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_import_cut_short_by_a_lock_finishes_once_and_purging_takes_its_parts() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "chatrestart").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let contact_id = new_id();
    let add = contact_id.clone();
    device
        .handle
        .edit(move |cx| Ok(vec![cx.editor.contact(&add, &contact("Anna"))?]))
        .await
        .unwrap()
        .unwrap();

    // Enough messages for two parts, and a file to hold the job up.
    let mut text = String::from("13/01/2024, 10:00 - Anna: IMG-1.jpg (file attached)\n");
    for n in 0..5_100 {
        text.push_str(&format!("13/01/2024, 10:01 - Anna: message {n}\n"));
    }
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("WhatsApp Chat - Anna.zip");
    let picture = drive_file_bytes(9 * 1024 * 1024);
    whatsapp_zip(&path, &text, &[("IMG-1.jpg", &picture)]);
    let mut request = import_request(&path, None);
    request.chats[0].contacts = vec![("p1".into(), contact_id.clone())];
    let id = device.handle.chat_import(request).await.unwrap().unwrap();
    device.handle.lock().await.unwrap();
    let dir =
        sealbook_vault::store::Store::account_dir(device.root.path(), device.account.account_id);
    if let Ok(sealed) = std::fs::read(dir.join("chat-imports.sbx")) {
        let name = b"Anna.zip";
        assert!(!sealed.windows(name.len()).any(|window| window == name));
    }
    device
        .handle
        .unlock(device.account.clone(), PASSWORD.into())
        .await
        .unwrap()
        .expect("unlock");
    finished(&device, id, |state| *state == TransferState::Done).await;
    assert!(!dir.join("chat-imports.sbx").exists());

    let model = device.model().await;
    let chat = only_chat(&model);
    assert_eq!(chat.message_count, 5_101);
    assert_eq!(model.chat_parts_of(&chat.id).len(), 2);
    assert_eq!(model.chats_for_contact(&contact_id).len(), 1);

    let gone = contact_id.clone();
    device
        .handle
        .edit(move |cx| trash::purge_unlinking(&cx.editor, cx.model, &[gone]))
        .await
        .unwrap()
        .unwrap();
    assert!(device
        .model()
        .await
        .chats_for_contact(&contact_id)
        .is_empty());

    let gone = chat.id.clone();
    device
        .handle
        .edit(move |cx| trash::purge_unlinking(&cx.editor, cx.model, &[gone]))
        .await
        .unwrap()
        .unwrap();
    let model = device.model().await;
    assert_eq!(model.chat_conversations().count(), 0);
    assert_eq!(model.chat_parts().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_stops_a_chat_export_and_takes_back_what_it_wrote() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "chatexportlock").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("WhatsApp Chat - Anna.zip");
    // Enough to fetch that the lock lands part way.
    let picture = drive_file_bytes(5 * 1024 * 1024);
    let text = "13/01/2024, 10:00 - Anna: a.jpg (file attached)\n\
                13/01/2024, 10:01 - Anna: b.jpg (file attached)\n";
    whatsapp_zip(&path, text, &[("a.jpg", &picture), ("b.jpg", &picture)]);
    assert_eq!(
        import(&device, import_request(&path, None)).await,
        TransferState::Done
    );
    let chat = only_chat(&*device.model().await);

    let out = tempfile::tempdir().unwrap();
    let exported = device
        .handle
        .chat_export(chat.id, out.path().into(), ExportFormat::Text);
    let written = || std::fs::read_dir(out.path()).unwrap().flatten();
    eventually("the first file to be under way", || {
        written().any(|entry| entry.path().join("media").exists())
    })
    .await;
    assert!(
        !out.path().join("Anna").exists(),
        "named before it was whole"
    );
    device.handle.lock().await.unwrap();

    assert!(
        !matches!(exported.await, Ok(Ok(_))),
        "the export finished after the lock"
    );
    eventually("the part-written export to go", || {
        written().next().is_none()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_cut_off_by_a_crash_is_removed_at_the_next_start() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "chatexportcrash").await;
    let device = Device::adopt(state).await;
    device.settled().await;
    device.handle.shutdown();

    // What a crash leaves: the folder, and the note of it.
    let out = tempfile::tempdir().unwrap();
    let folder = out.path().join(format!(".{}.part", Uuid::new_v4()));
    std::fs::create_dir_all(folder.join("media")).unwrap();
    std::fs::write(folder.join("media/a.jpg"), b"half").unwrap();
    let account =
        sealbook_vault::store::Store::account_dir(device.root.path(), device.account.account_id);
    let notes = serde_json::to_vec(&[&folder]).unwrap();
    std::fs::write(account.join("unfinished.json"), notes).unwrap();

    // Without a password: the person may never unlock it again.
    let reopened = spawn_vault(device.root.path(), &Events::default());
    eventually("the export to go", || !folder.exists()).await;
    reopened.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_import_takes_back_what_it_wrote() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "chatcancel").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    // The second part waits on a large file, leaving time to cancel after the
    // first is written.
    let mut text = String::new();
    for n in 0..5_000 {
        text.push_str(&format!("13/01/2024, 10:00 - Anna: message {n}\n"));
    }
    text.push_str("13/01/2024, 10:01 - Anna: VID-1.mp4 (file attached)\n");
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("WhatsApp Chat - Anna.zip");
    whatsapp_zip(
        &path,
        &text,
        &[("VID-1.mp4", &drive_file_bytes(64 * 1024 * 1024))],
    );
    let id = device
        .handle
        .chat_import(import_request(&path, None))
        .await
        .unwrap()
        .unwrap();
    let events = device.events.clone();
    eventually("the first part", || {
        events
            .latest_snapshot()
            .is_some_and(|(model, _, _)| model.chat_parts().count() == 1)
    })
    .await;
    device.handle.drive_cancel(id);
    finished(&device, id, |state| *state == TransferState::Cancelled).await;
    let events = device.events.clone();
    eventually("the part to go", || {
        events
            .latest_snapshot()
            .is_some_and(|(model, _, _)| model.chat_parts().count() == 0)
    })
    .await;
    assert_eq!(device.model().await.chat_conversations().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_sms_backup_brings_its_pictures() {
    let server = Server::start().await;
    let (_owner, state) = register(&server, "smsuser").await;
    let device = Device::adopt(state).await;
    device.settled().await;

    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("sms.xml");
    std::fs::write(
        &path,
        r#"<?xml version='1.0'?><smses count="2">
<sms address="+447700900123" date="1000" type="1" body="hi" contact_name="Anna" />
<mms date="2000" msg_box="1" address="+447700900123" contact_name="Anna"><parts>
<part ct="image/jpeg" cl="a.jpg" data="aGVsbG8=" /></parts></mms></smses>"#,
    )
    .unwrap();
    assert_eq!(
        import(&device, import_request(&path, None)).await,
        TransferState::Done
    );
    let chat = only_chat(&*device.model().await);
    assert_eq!((chat.message_count, chat.media_count), (2, 1));
    let model = device.model().await;
    let media = &model.chat_parts_of(&chat.id)[0].media[0];
    assert_eq!(media.file.filename, "a.jpg");
    let bytes = device
        .handle
        .drive_preview(chats::reference_of(&media.file).unwrap(), 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"hello");
}

async fn thread_texts(device: &Device, id: &str) -> Vec<String> {
    let thread = chats::thread(&*device.model().await, id).expect("a thread");
    let mut messages = Vec::new();
    for part in &thread.parts {
        let transcript = part.transcript.clone().expect("a stored transcript");
        let read = device
            .handle
            .chat_transcript(transcript)
            .await
            .unwrap()
            .expect("readable");
        messages.extend(thread.adopt(part, &read));
    }
    thread.order(messages).into_iter().map(|m| m.text).collect()
}

fn without_stamp(model: &VaultModel, id: &str) -> serde_json::Value {
    let raw = &model.get(id).expect("stored").raw;
    let mut payload: serde_json::Value = serde_json::from_str(raw).unwrap();
    let fields = payload.as_object_mut().unwrap();
    fields.remove("updatedAt");
    // Any edit spells out the collection an unfiled conversation is in.
    fields
        .entry("collectionId")
        .or_insert_with(|| default_chat_collection_id().into());
    payload
}

/// Merges `others` into `into`, pairing people as core suggests.
async fn merge_chats(device: &Device, into: String, others: Vec<String>) {
    device
        .handle
        .edit(move |cx| {
            let kept = chats::thread(cx.model, &into).expect("kept");
            let mut same = Vec::new();
            for id in &others {
                let other = chats::thread(cx.model, id).expect("other");
                let people = &other.conversation.participants;
                let matches =
                    sealbook_core::chat_people_matches(&kept.conversation.participants, people);
                for (person, found) in people.iter().zip(matches) {
                    same.extend(found.map(|found| chats::SamePerson {
                        thread: other.conversation.id.clone(),
                        person: person.id.clone(),
                        kept: found,
                    }));
                }
            }
            chats::merge(&cx.editor, cx.model, &into, &others, &same)
        })
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn merged_chats_read_as_one_and_unmerge_to_what_they_were() {
    let server = Server::start().await;
    let (_, state) = register(&server, "chatmerge").await;
    let a = Device::adopt(state).await;
    a.settled().await;

    // One WhatsApp chat exported twice, before and after a rename, and the
    // same two people on Instagram.
    let source = tempfile::tempdir().unwrap();
    let first = source.path().join("WhatsApp Chat - Anna.zip");
    let early = "13/01/2024, 10:00 - Anna: see the lighthouse\n\
                 13/01/2024, 10:01 - Me: yes\n";
    whatsapp_zip(&first, early, &[]);
    let renamed = source.path().join("WhatsApp Chat - Anna Smith.zip");
    let fuller = format!("{early}13/01/2024, 10:03 - Anna: later\n");
    whatsapp_zip(&renamed, &fuller.replace("Anna:", "Anna Smith:"), &[]);
    let instagram = source.path().join("message_1.json");
    std::fs::write(
        &instagram,
        r#"{"title":"Anna","participants":[{"name":"Anna"},{"name":"Me"}],"messages":[
            {"sender_name":"Anna","timestamp_ms":1705140120000,"content":"over here too"}]}"#,
    )
    .unwrap();
    for path in [&first, &renamed, &instagram] {
        assert_eq!(
            import(&a, import_request(path, None)).await,
            TransferState::Done
        );
    }

    let model = a.model().await;
    let id_of = |title: &str, format: &str| {
        model
            .chat_conversations()
            .find(|chat| chat.title == title && chat.source.format == format)
            .unwrap_or_else(|| panic!("{title} from {format}"))
            .id
            .clone()
    };
    let kept = id_of("Anna", "whatsapp");
    let twin = id_of("Anna Smith", "whatsapp");
    let other = id_of("Anna", "instagram");
    let before: Vec<_> = [&kept, &twin, &other]
        .map(|id| without_stamp(&model, id))
        .into();
    drop(model);

    merge_chats(&a, kept.clone(), vec![twin.clone(), other.clone()]).await;
    let merged = chats::thread(&*a.model().await, &other).expect("a thread");
    assert_eq!(merged.conversation.id, kept);
    assert_eq!(merged.sources.len(), 3);
    assert_eq!(merged.conversation.participants.len(), 2);
    assert_eq!(chats::threads(&*a.model().await).len(), 1);
    assert_eq!(
        thread_texts(&a, &kept).await,
        ["see the lighthouse", "yes", "over here too", "later"]
    );

    let found = a
        .handle
        .chat_search("lighthouse".into(), Some(twin.clone()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.hits.len(), 1);
    assert_eq!(found.hits[0].conversation_id, kept);

    let out = tempfile::tempdir().unwrap();
    let folder = a
        .handle
        .chat_export(kept.clone(), out.path().into(), ExportFormat::Text)
        .await
        .unwrap()
        .unwrap();
    let text = std::fs::read_to_string(folder.join("messages.txt")).unwrap();
    assert_eq!(text.matches("see the lighthouse").count(), 1);
    assert!(text.contains("2024-01-13T10:02:00Z"));

    for id in [&twin, &other] {
        let id = id.clone();
        a.handle
            .edit(move |cx| {
                Ok(chats::unmerge(&cx.editor, cx.model, &id)?
                    .into_iter()
                    .collect())
            })
            .await
            .unwrap()
            .unwrap();
    }
    let model = a.model().await;
    let after: Vec<_> = [&kept, &twin, &other]
        .map(|id| without_stamp(&model, id))
        .into();
    assert_eq!(after, before);
    drop(model);

    merge_chats(&a, kept.clone(), vec![twin.clone(), other.clone()]).await;
    let id = other.clone();
    a.handle
        .edit(move |cx| {
            let thread = chats::thread(cx.model, &id).expect("a thread");
            let anna = thread
                .conversation
                .participants
                .iter()
                .find(|person| person.name == "Anna")
                .expect("Anna");
            chats::rename_participant(&cx.editor, cx.model, &id, &anna.id, "Mum")
        })
        .await
        .unwrap()
        .unwrap();
    let renamed = chats::thread(&*a.model().await, &kept).expect("a thread");
    assert_eq!(renamed.conversation.title, "Mum");
    assert!(renamed.sources.iter().all(|source| source
        .participants
        .iter()
        .any(|person| person.alias.as_deref() == Some("Mum"))));

    let id = kept.clone();
    a.handle
        .edit(move |cx| {
            Ok(
                sealbook_vault::trash::trash(&cx.editor, cx.model, &id, cx.now)?
                    .into_iter()
                    .collect(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    let model = a.model().await;
    assert!(chats::threads(&model).is_empty());
    assert_eq!(sealbook_vault::trash::roots(&model, 0).len(), 1);
}

async fn delete_messages(device: &Device, chat: &str, texts: &[&str]) -> Result<bool, String> {
    let thread = chats::thread(&*device.model().await, chat).expect("a thread");
    let mut messages = Vec::new();
    for part in &thread.parts {
        let transcript = part.transcript.clone().expect("a stored transcript");
        let read = device.handle.chat_transcript(transcript).await.unwrap();
        messages.extend(thread.adopt(part, &read.expect("readable")));
    }
    let picked: std::collections::HashSet<u64> = thread
        .order(messages)
        .into_iter()
        .filter(|message| texts.contains(&message.text.as_str()))
        .map(|message| message.seq)
        .collect();
    assert_eq!(picked.len(), texts.len());
    device
        .handle
        .chat_delete_messages(chat.into(), picked)
        .await
        .unwrap()
        .map_err(|error| error.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_message_takes_its_files_everywhere_and_is_not_imported_again() {
    let server = Server::start().await;
    let (mut owner, state) = register(&server, "chatdelete").await;
    let joiner = pair(&server, &mut owner, "chatdelete").await;
    let a = Device::adopt(state).await;
    let b = Device::adopt(joiner.state.clone().unwrap()).await;
    a.settled().await;
    a.handle.set_thumbnailer(Arc::new(|_, _| {
        Some(sealbook_vault::transfers::DrivePreview {
            bytes: b"small".to_vec(),
            mime_type: "image/jpeg".into(),
            width: 1,
            height: 1,
        })
    }));

    let source = tempfile::tempdir().unwrap();
    let path = source.path().join("WhatsApp Chat - Anna.zip");
    let export = "13/01/2024, 10:00 - Anna: see the lighthouse\n\
        13/01/2024, 10:01 - Bo: IMG-1.jpg (file attached)\nfirst picture\n\
        13/01/2024, 10:02 - Bo: IMG-2.jpg (file attached)\nsecond picture\n\
        13/01/2024, 10:03 - Anna: goodbye\n";
    let files: [(&str, &[u8]); 2] = [("IMG-1.jpg", b"one"), ("IMG-2.jpg", b"two")];
    whatsapp_zip(&path, export, &files);
    assert_eq!(
        import(&a, import_request(&path, None)).await,
        TransferState::Done
    );
    let chat = only_chat(&*a.model().await).id;
    let part = a.model().await.chat_parts_of(&chat)[0].clone();
    let old_transcript = part.transcript.clone().unwrap().id;
    let media = |name: &str| {
        let found = part.media.iter().find(|media| media.file.filename == name);
        let found = found.expect("stored");
        [
            found.file.id.clone(),
            found.preview.clone().expect("a preview").id,
        ]
    };
    let (first, second) = (media("IMG-1.jpg"), media("IMG-2.jpg"));
    assert_eq!(stored_attachments(&server).await.len(), 5);

    // The second picture is also in Drive, as a record over the same file.
    let draft = sealbook_core::CoreDriveFileDraft {
        name: "IMG-2.jpg".into(),
        folder_id: sealbook_core::default_drive_folder_id(),
        file: part
            .media
            .iter()
            .find(|media| media.file.id == second[0])
            .map(|media| media.file.clone()),
        ..Default::default()
    };
    a.handle
        .edit(move |cx| Ok(vec![cx.editor.drive_file(&new_id(), &draft)?]))
        .await
        .unwrap()
        .unwrap();

    let gone = ["first picture", "second picture", "goodbye"];
    assert_eq!(delete_messages(&a, &chat, &gone).await, Ok(true));

    let after = only_chat(&*a.model().await);
    assert_eq!((after.message_count, after.media_count), (1, 0));
    assert_eq!(after.last_preview.as_deref(), Some("see the lighthouse"));
    assert_eq!(after.last_at.as_deref(), Some("2024-01-13T10:00:00"));
    let model = a.model().await;
    let kept = model.chat_parts_of(&chat)[0].clone();
    assert_eq!((kept.id, kept.message_count), (part.id.clone(), 1));
    assert!(kept.media.is_empty());
    assert!(chats::media_tree(&model).is_empty());
    let transcript = kept.transcript.unwrap().id;
    let mut left = vec![transcript.clone(), second[0].clone()];
    left.sort();
    assert_eq!(stored_attachments(&server).await, left);
    for id in [&old_transcript, &first[0], &first[1], &second[1]] {
        assert!(
            !any_path_contains(a.root.path(), id),
            "{id} is still cached"
        );
    }

    let events = b.events.clone();
    eventually("the other device to see the deletion", || {
        events.latest_snapshot().is_some_and(|(model, _, _)| {
            model
                .chat_parts_of(&chat)
                .iter()
                .any(|part| part.message_count == 1)
        })
    })
    .await;
    assert_eq!(thread_texts(&b, &chat).await, ["see the lighthouse"]);

    // The same export again, and a longer one.
    let again = import_request(&path, Some(chat.clone()));
    assert_eq!(import(&a, again).await, TransferState::Skipped);
    whatsapp_zip(
        &path,
        &format!("{export}14/01/2024, 09:00 - Anna: back\n"),
        &files,
    );
    let longer = import_request(&path, Some(chat.clone()));
    assert_eq!(import(&a, longer).await, TransferState::Done);
    assert_eq!(
        thread_texts(&a, &chat).await,
        ["see the lighthouse", "back"]
    );
}

fn any_path_contains(dir: &Path, name: &str) -> bool {
    std::fs::read_dir(dir).unwrap().flatten().any(|entry| {
        entry.file_name().to_string_lossy().contains(name)
            || entry.path().is_dir() && any_path_contains(&entry.path(), name)
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_merged_message_takes_its_copy_and_nothing_goes_offline() {
    let mut server = Server::start().await;
    let (_, state) = register(&server, "chatdeletemerged").await;
    let a = Device::adopt(state).await;
    a.settled().await;

    let source = tempfile::tempdir().unwrap();
    let text = "13/01/2024, 10:00 - Anna: see the lighthouse\n13/01/2024, 10:01 - Me: yes\n";
    let first = source.path().join("WhatsApp Chat - Anna.zip");
    let second = source.path().join("WhatsApp Chat - Anna Smith.zip");
    whatsapp_zip(&first, text, &[]);
    whatsapp_zip(&second, &text.replace("Anna:", "Anna Smith:"), &[]);
    let mut ids = Vec::new();
    for path in [&first, &second] {
        let before = ids.clone();
        import(&a, import_request(path, None)).await;
        ids.extend(
            a.model()
                .await
                .chat_conversations()
                .map(|chat| chat.id.clone())
                .filter(|id| !before.contains(id)),
        );
    }
    merge_chats(&a, ids[0].clone(), vec![ids[1].clone()]).await;
    assert_eq!(
        thread_texts(&a, &ids[0]).await,
        ["see the lighthouse", "yes"]
    );

    assert_eq!(delete_messages(&a, &ids[0], &["yes"]).await, Ok(true));
    assert_eq!(thread_texts(&a, &ids[0]).await, ["see the lighthouse"]);
    for id in &ids {
        let left: Vec<String> = messages_of(&a, id)
            .await
            .into_iter()
            .filter(|message| !message.removed)
            .map(|message| message.text)
            .collect();
        assert_eq!(left, ["see the lighthouse"]);
    }
    assert_eq!(stored_attachments(&server).await.len(), 2);

    server.stop();
    delete_messages(&a, &ids[0], &["see the lighthouse"])
        .await
        .expect_err("it needs the server");
    assert_eq!(thread_texts(&a, &ids[0]).await, ["see the lighthouse"]);
}
