//! The StateActor: the one owner of the device's copy of the vault, the outbox
//! and the model. It answers the host and the NetWorker in turn and never waits
//! on the network, so an edit is queued, saved and shown before the server hears
//! of it.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rustls_pki_types::CertificateDer;
use sealbook_client::LocalState;
use sealbook_client::{CatchUp, FlushSent};
use sealbook_core::{
    device_label_ensure, local_vault_read, local_vault_write, outbox_fail, outbox_push,
    outbox_read, outbox_settle_sent, outbox_write, CoreDeviceLabelObject, CorePayloadKind,
    FlushDrop, LocalVault, Outbox, PendingWrite, DEVICE_LABEL_CONTENT_TYPE,
};
use sealbook_protocol::{
    SessionRef, DEFAULT_ADDRESS_BOOK_ID, DEFAULT_ADDRESS_BOOK_NAME, DEFAULT_BOOKMARK_COLLECTION_ID,
    DEFAULT_BOOKMARK_COLLECTION_NAME, DEFAULT_CALENDAR_COLOR, DEFAULT_CALENDAR_ID,
    DEFAULT_CALENDAR_NAME, DEFAULT_CHAT_COLLECTION_ID, DEFAULT_CHAT_COLLECTION_NAME,
    DEFAULT_DRIVE_FOLDER_ID, DEFAULT_DRIVE_FOLDER_NAME, DEFAULT_NOTEBOOK_ID, DEFAULT_NOTEBOOK_NAME,
    DEFAULT_TASK_LIST_ID, DEFAULT_TASK_LIST_NAME,
};
use tokio::sync::{mpsc, oneshot, Notify};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::attachment_sweep;
use crate::attachments::{AttachmentCache, AttachmentCommand, DEFAULT_BUDGET};
use crate::edits::{now_rfc3339, Editor, NotebookEdit};
use crate::model::{ChangeSet, VaultModel};
use crate::net::{NetCommand, NetWorker};
use crate::sessions;
use crate::store::{
    self, AccountEntry, Identity, Store, StoreError, DEVICE_RECORD, DEVICE_SETTINGS_RECORD,
    DRAFTS_RECORD, OUTBOX_RECORD, PIN_RECORD, VAULT_RECORD,
};
use crate::transfers::{TransferCommand, IMPORT_RECORD, QUEUE_RECORD};
use crate::trash;

use crate::{
    AccountRequest, Command, EditContext, EventSink, KeyChange, KeyChanged, SyncStatus,
    VaultConfig, VaultError, VaultEvent,
};

/// Everything a new storage key has to carry over, besides the device record.
const SEALED_RECORDS: [&str; 5] = [
    VAULT_RECORD,
    OUTBOX_RECORD,
    DRAFTS_RECORD,
    PIN_RECORD,
    DEVICE_SETTINGS_RECORD,
];

/// The copies the NetWorker plans a round from.
pub(crate) struct Input {
    pub vault: LocalVault,
    pub outbox: Outbox,
}

/// What the NetWorker tells the StateActor. Anything with a `reply` is the
/// NetWorker waiting for the copies as they are after the change.
pub(crate) enum NetReport {
    Input {
        reply: oneshot::Sender<Input>,
    },
    CaughtUp {
        read: CatchUp,
        reply: oneshot::Sender<Input>,
    },
    Dropped {
        drops: Vec<FlushDrop>,
        planned: Outbox,
        reply: oneshot::Sender<Input>,
    },
    Sent {
        sent: FlushSent,
        planned: Outbox,
        reply: oneshot::Sender<Input>,
    },
    Failed {
        ids: Vec<String>,
        reason: String,
        reply: oneshot::Sender<Input>,
    },
    /// The device record changed (a new session token, a pinned roster).
    Device(Box<LocalState>),
    /// A session is live at the server. It can arrive after a lock.
    Session {
        saved_as: Uuid,
        server: String,
        session: SessionRef,
    },
    Status(SyncStatus),
    /// The first sign-in of an unlock finished. `offline` is why it did not
    /// reach the server, for an unlock with nothing saved to open meanwhile.
    Connected {
        offline: Option<VaultError>,
    },
    SignInNeeded,
    RotationOwed {
        upgrade: bool,
    },
    /// The model was just read whole: queue the deletes for expired trash.
    SweepTrash {
        reply: oneshot::Sender<Result<usize, VaultError>>,
    },
    /// The vault was just read whole: the attachment ids it names, recording
    /// a sweep as made when it is for one.
    AttachmentReferences {
        sweep_at: Option<i64>,
        reply: oneshot::Sender<Result<Vec<uuid::Uuid>, VaultError>>,
    },
    /// Edits are held back while a key change runs.
    Block(bool),
    /// The password or the username changed: seal every local record again.
    Rekey {
        password: Zeroizing<String>,
        username: Option<String>,
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
}

pub(crate) enum Message {
    Command(Command),
    Net(NetReport),
}

struct Session {
    account: AccountEntry,
    store: Store,
    device: LocalState,
    vault: LocalVault,
    outbox: Outbox,
    model: Arc<VaultModel>,
    blocked: bool,
    defaults_checked: bool,
    /// Waiting for the first sign-in because there is nothing saved to show.
    unlock_reply: Option<oneshot::Sender<Result<AccountEntry, VaultError>>>,
}

struct Actor {
    config: Arc<VaultConfig>,
    sink: EventSink,
    net: mpsc::UnboundedSender<NetCommand>,
    attachments: mpsc::UnboundedSender<AttachmentCommand>,
    transfers: mpsc::UnboundedSender<TransferCommand>,
    session: Option<Session>,
    /// Accounts signed out of since the vault started. A sign-in still under way
    /// then leaves a session that has to be ended too.
    signed_out: HashSet<Uuid>,
    /// Tells [`sessions::run`] there are more sessions to end.
    ended: Arc<Notify>,
}

/// Runs the StateActor and the NetWorker until a [`Command::Shutdown`].
pub(crate) async fn run(
    config: Arc<VaultConfig>,
    sink: EventSink,
    mut commands: mpsc::UnboundedReceiver<Command>,
    own: mpsc::WeakUnboundedSender<Command>,
) {
    let (state_tx, mut inbox) = mpsc::unbounded_channel::<Message>();
    let (net_tx, net_rx) = mpsc::unbounded_channel::<NetCommand>();
    let worker = NetWorker::new(config.clone(), state_tx.clone());
    let net_task = tokio::task::spawn_local(worker.run(net_rx));
    let (attachment_tx, attachment_rx) = mpsc::unbounded_channel::<AttachmentCommand>();
    let attachment_task = tokio::task::spawn_local(crate::attachments::run(attachment_rx));
    let (transfer_tx, transfer_rx) = mpsc::unbounded_channel::<TransferCommand>();
    let unwiped = crate::transfers::clear_leftovers(&config.data_root);
    let transfer_task = tokio::task::spawn_local(crate::transfers::run(
        sink.clone(),
        own,
        transfer_rx,
        unwiped,
    ));

    let ended = Arc::new(Notify::new());
    let ended_task = tokio::task::spawn_local(sessions::run(
        config.data_root.clone(),
        ended.clone(),
        config.timing.pending_poll,
    ));

    let forward = {
        let state_tx = state_tx.clone();
        tokio::task::spawn_local(async move {
            while let Some(command) = commands.recv().await {
                if state_tx.send(Message::Command(command)).is_err() {
                    break;
                }
            }
        })
    };

    let mut actor = Actor {
        config,
        sink,
        net: net_tx.clone(),
        attachments: attachment_tx,
        transfers: transfer_tx,
        session: None,
        signed_out: HashSet::new(),
        ended,
    };
    while let Some(message) = inbox.recv().await {
        match message {
            Message::Command(Command::Shutdown) => break,
            Message::Command(command) => actor.command(command).await,
            Message::Net(report) => actor.report(report).await,
        }
    }
    actor.close_session();
    let _ = net_tx.send(NetCommand::Stop);
    drop(net_tx);
    // A round waiting on a reply from here would wait forever: dropping the inbox
    // drops those replies. One stuck in a slow request is given a moment, then cut.
    drop(inbox);
    let abort = net_task.abort_handle();
    if tokio::time::timeout(std::time::Duration::from_secs(2), net_task)
        .await
        .is_err()
    {
        abort.abort();
    }
    forward.abort();
    attachment_task.abort();
    transfer_task.abort();
    ended_task.abort();
}

impl Actor {
    fn emit(&self, event: VaultEvent) {
        (self.sink)(event);
    }

    fn snapshot(&self, changes: ChangeSet) {
        if let Some(session) = &self.session {
            self.emit(VaultEvent::Snapshot {
                model: session.model.clone(),
                changes,
                pending: session.outbox.writes.len(),
                failed: session.outbox.failed.len(),
            });
        }
    }

    async fn command(&mut self, command: Command) {
        match command {
            Command::Unlock {
                account,
                password,
                reply,
            } => self.unlock(account, password, reply).await,
            Command::Adopt {
                state,
                password,
                reply,
            } => self.adopt(*state, password, reply).await,
            Command::Edit { build, reply } => {
                let _ = reply.send(self.edit(build));
            }
            Command::SyncNow => {
                let _ = self.net.send(NetCommand::SyncNow);
            }
            Command::Focus => {
                let _ = self.net.send(NetCommand::Focus);
            }
            Command::Reconnect { password, reply } => {
                if self.session.is_some() {
                    let _ = self.net.send(NetCommand::Reconnect { password, reply });
                } else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                }
            }
            Command::TrustCertificate { pinned, reply } => {
                let Some(session) = &self.session else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                };
                if let Err(error) = save_pin(&session.store, pinned.as_ref()) {
                    let _ = reply.send(Err(error.into()));
                    return;
                }
                self.config.pinned_certificate.set(pinned.clone());
                self.note_session(session, None);
                let _ = self.attachments.send(AttachmentCommand::Trust {
                    pinned: pinned.clone(),
                });
                let _ = self.transfers.send(TransferCommand::Trust { pinned });
                let _ = self.net.send(NetCommand::Trust { reply });
            }
            Command::CertificatePinned { reply } => {
                let pinned = self
                    .session
                    .as_ref()
                    .is_some_and(|session| matches!(session.store.read(PIN_RECORD), Ok(Some(_))));
                let _ = reply.send(pinned);
            }
            Command::ForgetCertificate { reply } => {
                let _ = reply.send(match &self.session {
                    Some(session) => save_pin(&session.store, None).map_err(VaultError::from),
                    None => Err(VaultError::NotUnlocked),
                });
            }
            Command::KeyChange { change, reply } => self.key_change(change, reply),
            Command::Account(request) => match &self.session {
                None => request.fail(VaultError::NotUnlocked),
                Some(session) => match request {
                    AccountRequest::SweepAttachments { reply }
                        if !attachment_sweep::due(
                            session.store.path(),
                            jiff::Timestamp::now().as_second(),
                        ) =>
                    {
                        let _ = reply.send(Ok(None));
                    }
                    request => {
                        let _ = self.net.send(NetCommand::Account(request));
                    }
                },
            },
            Command::Attachment(command) => {
                if self.session.is_some() {
                    let _ = self.attachments.send(command);
                } else {
                    fail_attachment(command);
                }
            }
            Command::Transfer(command) => {
                if self.session.is_some() || command.outlives_session() {
                    let _ = self.transfers.send(command);
                } else {
                    command.fail(VaultError::NotUnlocked);
                }
            }
            Command::CheckPassword { password, reply } => {
                let Some(session) = &self.session else {
                    let _ = reply.send(false);
                    return;
                };
                let check = session.store.password_check();
                tokio::task::spawn_blocking(move || {
                    let _ = reply.send(check(&password));
                });
            }
            Command::Model { reply } => {
                let _ = reply.send(self.session.as_ref().map(|session| session.model.clone()));
            }
            Command::SaveDrafts { bytes, reply } => {
                let _ = reply.send(self.save_drafts(&bytes));
            }
            Command::TakeDrafts { reply } => {
                let _ = reply.send(self.take_drafts());
            }
            Command::SaveDeviceSettings { bytes, reply } => {
                let _ = reply.send(self.save_device_settings(&bytes));
            }
            Command::EndSavedSessions { account_id, reply } => {
                let _ = reply.send(self.end_saved_sessions(account_id));
            }
            Command::Lock { reply } => {
                self.lock();
                let _ = reply.send(());
            }
            Command::Shutdown => unreachable!("handled by the run loop"),
        }
    }

    async fn unlock(
        &mut self,
        account: AccountEntry,
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<AccountEntry, VaultError>>,
    ) {
        if self.session.is_some() {
            let _ = reply.send(Err(VaultError::AlreadyUnlocked));
            return;
        }
        let root = self.config.data_root.clone();
        let entry = account.clone();
        let pass = password.clone();
        let hardware = self.config.hardware.clone();
        // Stretching the password takes a moment: not on the runtime's thread.
        let opened = tokio::task::spawn_blocking(move || {
            let (mut store, device) = Store::open(&root, &entry, &pass, hardware)?;
            let device: LocalState = serde_json::from_slice(&device)
                .map_err(|_| StoreError::Corrupt(DEVICE_RECORD.to_string()))?;
            let vault = read_vault(&store)?;
            let outbox = read_outbox(&store)?;
            let unprotected = if store.can_protect() {
                store
                    .protect(&pass, &SEALED_RECORDS, &[QUEUE_RECORD, IMPORT_RECORD])
                    .err()
            } else {
                None
            };
            Ok::<_, StoreError>((store, device, vault, outbox, unprotected))
        })
        .await;
        let (store, device, vault, outbox, unprotected) = match opened {
            Ok(Ok(opened)) => opened,
            Ok(Err(error)) => {
                let _ = reply.send(Err(error.into()));
                return;
            }
            Err(_) => {
                let _ = reply.send(Err(VaultError::Gone));
                return;
            }
        };
        if let Some(error) = unprotected {
            self.emit(VaultEvent::Notice(format!(
                "Only your password protects the copy saved on this device. Tying it to the device failed and will be tried again at the next unlock: {error}"
            )));
        }
        if let Err(error) = self.apply_pin(&store) {
            let _ = reply.send(Err(error.into()));
            return;
        }
        let mut account = account;
        if account.username != store.identity().username {
            account.username = store.identity().username.clone();
            if let Err(error) = store::remember_account(&self.config.data_root, account.clone()) {
                self.emit(VaultEvent::Notice(format!(
                    "Could not save the account's new name: {error}"
                )));
            }
        }
        self.begin(
            account,
            store,
            device,
            vault,
            outbox,
            password,
            Some(reply),
            true,
        );
    }

    async fn adopt(
        &mut self,
        state: LocalState,
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<AccountEntry, VaultError>>,
    ) {
        if self.session.is_some() {
            let _ = reply.send(Err(VaultError::AlreadyUnlocked));
            return;
        }
        if state.account_id.is_nil() {
            let _ = reply.send(Err(VaultError::NotSignedIn));
            return;
        }
        let root = self.config.data_root.clone();
        let identity = Identity {
            server: state.server.clone(),
            username: state.username.clone(),
            account_id: state.account_id,
            collection_id: state.collection_id,
            device_id: state.device_id,
        };
        let account = AccountEntry {
            account_id: state.account_id,
            server: state.server.clone(),
            username: state.username.clone(),
        };
        let device_bytes = Zeroizing::new(serde_json::to_vec(&state).expect("state serialises"));
        let pass = password.clone();
        let accepted = self.config.pinned_certificate.accepted().flatten();
        let hardware = self.config.hardware.clone();
        let created = tokio::task::spawn_blocking(move || {
            let store = Store::create(&root, identity, &pass, &device_bytes, hardware)?;
            // These also clear a pin and settings left by an earlier sign-in to this account.
            save_pin(&store, accepted.as_ref())?;
            store.remove(DEVICE_SETTINGS_RECORD)?;
            store::remember_account(
                &root,
                AccountEntry {
                    account_id: store.identity().account_id,
                    server: store.identity().server.clone(),
                    username: store.identity().username.clone(),
                },
            )?;
            Ok::<_, StoreError>(store)
        })
        .await;
        let store = match created {
            Ok(Ok(store)) => store,
            Ok(Err(error)) => {
                let _ = reply.send(Err(error.into()));
                return;
            }
            Err(_) => {
                let _ = reply.send(Err(VaultError::Gone));
                return;
            }
        };
        // Saved, so no longer an answer waiting for an account.
        let trust = &self.config.pinned_certificate;
        trust.set(trust.get());
        // A new account has nothing to show, but the person just signed in, so
        // the session is already live and there is nothing to wait for.
        let vault = LocalVault {
            version: sealbook_core::LOCAL_VAULT_VERSION,
            ..LocalVault::default()
        };
        self.begin(
            account,
            store,
            state,
            vault,
            Outbox::default(),
            password,
            Some(reply),
            false,
        );
    }

    /// Saves a certificate the person just accepted, or else takes up the one
    /// saved with the account.
    fn apply_pin(&self, store: &Store) -> Result<(), StoreError> {
        let trust = &self.config.pinned_certificate;
        if let Some(accepted) = trust.accepted() {
            save_pin(store, accepted.as_ref())?;
            trust.set(accepted);
            return Ok(());
        }
        match store.read(PIN_RECORD) {
            Ok(Some(der)) => trust.set(Some(CertificateDer::from(der))),
            Ok(None) => {}
            // Dropped, so that it cannot fail a password change later. The
            // server then has to be trusted again.
            Err(error) => {
                store.remove(PIN_RECORD)?;
                self.emit(VaultEvent::Notice(format!(
                    "The saved server certificate could not be read: {error}"
                )));
            }
        }
        Ok(())
    }

    fn read_device_settings(&self, store: &Store) -> Option<Vec<u8>> {
        store.read(DEVICE_SETTINGS_RECORD).unwrap_or_else(|error| {
            self.emit(VaultEvent::Notice(format!(
                "The settings saved on this device could not be read: {error}"
            )));
            // Dropped, so that it cannot fail a password change later.
            if let Err(error) = store.remove(DEVICE_SETTINGS_RECORD) {
                self.emit(VaultEvent::Notice(format!(
                    "The damaged settings could not be removed: {error}"
                )));
            }
            None
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn begin(
        &mut self,
        account: AccountEntry,
        store: Store,
        device: LocalState,
        vault: LocalVault,
        outbox: Outbox,
        password: Zeroizing<String>,
        reply: Option<oneshot::Sender<Result<AccountEntry, VaultError>>>,
        wait_if_empty: bool,
    ) {
        self.emit(VaultEvent::DeviceSettings(
            self.read_device_settings(&store),
        ));
        let model = Arc::new(VaultModel::rebuild(&vault, &outbox));
        let empty = vault.objects.is_empty() && outbox.writes.is_empty();
        let mut session = Session {
            account: account.clone(),
            store,
            device: device.clone(),
            vault,
            outbox,
            model,
            blocked: false,
            defaults_checked: false,
            unlock_reply: None,
        };
        match reply {
            Some(reply) if empty && wait_if_empty => {
                session.unlock_reply = Some(reply);
            }
            Some(reply) => {
                let _ = reply.send(Ok(account));
            }
            None => {}
        }
        self.tell_attachments(&session);
        let saved_as = session.account.account_id;
        self.signed_out.remove(&saved_as);
        self.note_session(&session, session.device.session_ref());
        self.session = Some(session);
        self.snapshot(ChangeSet {
            changes: Vec::new(),
            everything: true,
        });
        let _ = self.net.send(NetCommand::Connect {
            saved_as,
            state: Box::new(device),
            password,
        });
    }

    fn tell_attachments(&self, session: &Session) {
        let _ = self.attachments.send(AttachmentCommand::Session {
            state: Box::new(session.device.clone()),
            cache: AttachmentCache::new(
                session.store.path().join("attachments"),
                session.store.blob_sealer(),
                DEFAULT_BUDGET,
            ),
            pinned: self.config.pinned_certificate.get(),
        });
        let _ = self.transfers.send(TransferCommand::Session {
            state: Box::new(session.device.clone()),
            account_dir: session.store.path().to_path_buf(),
            sealer: session.store.blob_sealer(),
            pinned: self.config.pinned_certificate.get(),
        });
    }

    fn close_session(&mut self) {
        let _ = self.attachments.send(AttachmentCommand::End);
        let _ = self.transfers.send(TransferCommand::End);
        if let Some(mut session) = self.session.take() {
            let _ = save_vault(&session.store, &session.vault);
            let _ = save_outbox(&session.store, &session.outbox);
            if let Some(reply) = session.unlock_reply.take() {
                let _ = reply.send(Err(VaultError::Gone));
            }
        }
    }

    fn lock(&mut self) {
        if self.session.is_none() {
            return;
        }
        self.close_session();
        let _ = self.net.send(NetCommand::Disconnect);
        self.emit(VaultEvent::Locked);
    }

    /// Keeps what a later sign-out needs to end `session`, with the certificate
    /// now trusted for its server.
    fn note_session(&self, open: &Session, session: Option<SessionRef>) {
        let noted = sessions::record(
            open.store.path(),
            &open.account.server,
            self.config.pinned_certificate.get(),
            session,
        );
        self.warn_unnoted(noted);
    }

    fn warn_unnoted(&self, noted: Result<(), StoreError>) {
        if let Err(error) = noted {
            self.emit(VaultEvent::Notice(format!(
                "Signing out of this device may not end this sign-in at the server, where it lasts up to a day: {error}"
            )));
        }
    }

    fn end_saved_sessions(&mut self, account_id: Uuid) -> Result<(), VaultError> {
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.account.account_id == account_id)
        {
            return Err(VaultError::AlreadyUnlocked);
        }
        self.signed_out.insert(account_id);
        let root = &self.config.data_root;
        sessions::end_all(root, &Store::account_dir(root, account_id))?;
        self.ended.notify_one();
        Ok(())
    }

    /// Keeps `bytes`, sealed with the account's records, until the next unlock
    /// takes them. Empty bytes clear what was kept.
    fn save_drafts(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        let session = self.session.as_ref().ok_or(VaultError::NotUnlocked)?;
        if bytes.is_empty() {
            session.store.remove(DRAFTS_RECORD)?;
        } else {
            session.store.write(DRAFTS_RECORD, bytes)?;
        }
        Ok(())
    }

    /// What [`Self::save_drafts`] kept, which is deleted as it is read: a form
    /// comes back once. A record that cannot be opened is dropped.
    fn take_drafts(&mut self) -> Result<Option<Vec<u8>>, VaultError> {
        let session = self.session.as_ref().ok_or(VaultError::NotUnlocked)?;
        let kept = session.store.read(DRAFTS_RECORD).unwrap_or(None);
        session.store.remove(DRAFTS_RECORD)?;
        Ok(kept)
    }

    fn save_device_settings(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        let session = self.session.as_ref().ok_or(VaultError::NotUnlocked)?;
        session.store.write(DEVICE_SETTINGS_RECORD, bytes)?;
        Ok(())
    }

    fn edit(&mut self, build: crate::EditFn) -> Result<ChangeSet, VaultError> {
        let session = self.session.as_mut().ok_or(VaultError::NotUnlocked)?;
        if session.blocked {
            return Err(VaultError::EditsBlocked);
        }
        let now = now_rfc3339();
        let writes = build(&EditContext {
            editor: Editor::new(&session.vault, &now),
            model: &session.model,
            now: &now,
        })?;
        if writes.is_empty() {
            return Ok(ChangeSet::default());
        }
        let ids = push_all(&mut session.outbox, writes);
        save_outbox(&session.store, &session.outbox)?;
        let changes =
            Arc::make_mut(&mut session.model).update(&session.vault, &session.outbox, &ids, false);
        self.snapshot(changes.clone());
        let _ = self.net.send(NetCommand::Edited);
        Ok(changes)
    }

    /// Chosen here rather than by the NetWorker, so an item restored on this
    /// device while the vault was being read is seen and kept.
    fn sweep_trash(&mut self) -> Result<usize, VaultError> {
        let purged = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&purged);
        let now_secs = jiff::Timestamp::now().as_second();
        self.edit(Box::new(move |ctx| {
            let writes = trash::expired_writes(&ctx.editor, ctx.model, now_secs)?;
            let deletes = writes.iter().filter(|write| write.tombstone).count();
            count.store(deletes, Ordering::Relaxed);
            Ok(writes)
        }))?;
        Ok(purged.load(Ordering::Relaxed))
    }

    fn attachment_references(&self, sweep_at: Option<i64>) -> Result<Vec<uuid::Uuid>, VaultError> {
        let session = self.session.as_ref().ok_or(VaultError::NotUnlocked)?;
        let ids = attachment_sweep::referenced(&session.vault, &session.outbox)
            .map_err(VaultError::UnreadReferences)?;
        if let Some(now_secs) = sweep_at {
            attachment_sweep::mark_swept(session.store.path(), now_secs)
                .map_err(|error| StoreError::io("record the attachment sweep", error))?;
        }
        Ok(ids)
    }

    fn key_change(
        &mut self,
        change: KeyChange,
        reply: oneshot::Sender<Result<KeyChanged, VaultError>>,
    ) {
        if self.session.is_none() {
            let _ = reply.send(Err(VaultError::NotUnlocked));
            return;
        }
        let _ = self.net.send(NetCommand::KeyChange { change, reply });
    }

    async fn report(&mut self, report: NetReport) {
        match report {
            NetReport::Input { reply } => self.answer(reply, ChangeSet::default()),
            NetReport::CaughtUp { read, reply } => self.caught_up(read, reply),
            NetReport::Dropped {
                drops,
                planned,
                reply,
            } => self.dropped(drops, planned, reply),
            NetReport::Sent {
                sent,
                planned,
                reply,
            } => self.sent(sent, planned, reply),
            NetReport::Failed { ids, reason, reply } => {
                if let Some(session) = self.session.as_mut() {
                    session.outbox = outbox_fail(&session.outbox, &ids, &reason);
                    let _ = save_outbox(&session.store, &session.outbox);
                    let changes = Arc::make_mut(&mut session.model).update(
                        &session.vault,
                        &session.outbox,
                        &ids,
                        false,
                    );
                    self.snapshot(changes);
                }
                self.answer(reply, ChangeSet::default());
            }
            NetReport::Device(state) => {
                let saved = self.session.as_mut().map(|session| {
                    let bytes = Zeroizing::new(serde_json::to_vec(&*state).expect("serialises"));
                    let saved = session.store.write(DEVICE_RECORD, &bytes);
                    session.device = *state;
                    saved
                });
                if let Some(session) = self.session.as_ref() {
                    self.tell_attachments(session);
                }
                if let Some(Err(error)) = saved {
                    self.emit(VaultEvent::Notice(format!(
                        "Could not save this device's sign-in: {error}"
                    )));
                }
            }
            NetReport::Session {
                saved_as,
                server,
                session,
            } => {
                let root = &self.config.data_root;
                let pinned = self.config.pinned_certificate.get();
                let noted = if self.signed_out.contains(&saved_as) {
                    let ended = sessions::end_one(root, &server, pinned, session);
                    self.ended.notify_one();
                    ended
                } else {
                    let dir = Store::account_dir(root, saved_as);
                    sessions::record(&dir, &server, pinned, Some(session))
                };
                self.warn_unnoted(noted);
            }
            NetReport::Status(status) => self.emit(VaultEvent::Sync(status)),
            NetReport::Connected { offline } => {
                if let Some(session) = self.session.as_mut() {
                    if let Some(reply) = session.unlock_reply.take() {
                        match offline {
                            None => {
                                let _ = reply.send(Ok(session.account.clone()));
                            }
                            Some(error) => {
                                let _ = reply.send(Err(error));
                                self.lock();
                            }
                        }
                    }
                }
            }
            NetReport::SignInNeeded => {
                if let Some(session) = self.session.as_mut() {
                    if let Some(reply) = session.unlock_reply.take() {
                        let _ = reply.send(Err(VaultError::OfflineAndEmpty));
                        self.lock();
                        return;
                    }
                }
                self.emit(VaultEvent::SignInNeeded);
            }
            NetReport::RotationOwed { upgrade } => {
                if let Some(session) = self.session.as_mut() {
                    if let Some(reply) = session.unlock_reply.take() {
                        let _ = reply.send(Ok(session.account.clone()));
                    }
                }
                self.emit(VaultEvent::RotationOwed { upgrade });
            }
            NetReport::SweepTrash { reply } => {
                let _ = reply.send(self.sweep_trash());
            }
            NetReport::AttachmentReferences { sweep_at, reply } => {
                let _ = reply.send(self.attachment_references(sweep_at));
            }
            NetReport::Block(on) => {
                if let Some(session) = self.session.as_mut() {
                    session.blocked = on;
                }
            }
            NetReport::Rekey {
                password,
                username,
                reply,
            } => {
                let result = self.rekey(&password, username);
                let _ = reply.send(result);
            }
        }
    }

    fn rekey(&mut self, password: &str, username: Option<String>) -> Result<(), StoreError> {
        let root = &self.config.data_root;
        let Some(session) = self.session.as_mut() else {
            return Err(StoreError::Corrupt("no open account".into()));
        };
        match username {
            Some(username) => {
                session.store.rename(password, &username, &SEALED_RECORDS)?;
                session.account.username = username;
                store::remember_account(root, session.account.clone())?;
            }
            None => session.store.rekey(password, &SEALED_RECORDS)?,
        }
        // The attachment cache is sealed under the key that just changed.
        if let Some(session) = self.session.as_ref() {
            self.tell_attachments(session);
        }
        Ok(())
    }

    fn answer(&self, reply: oneshot::Sender<Input>, changes: ChangeSet) {
        if let Some(session) = &self.session {
            let _ = reply.send(Input {
                vault: session.vault.clone(),
                outbox: session.outbox.clone(),
            });
            if !changes.is_empty() {
                self.snapshot(changes);
            }
        }
        // With no session the reply is dropped, which ends the NetWorker's round.
    }

    fn caught_up(&mut self, read: CatchUp, reply: oneshot::Sender<Input>) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        let was_full = read.full;
        let ids: Vec<String> = read.rows.iter().map(|row| row.id.clone()).collect();
        session.vault = read.apply(&session.vault);
        let mut changes = Arc::make_mut(&mut session.model).update(
            &session.vault,
            &session.outbox,
            &ids,
            was_full,
        );
        if read.unreadable > 0 {
            self.emit(VaultEvent::Notice(format!(
                "{} item(s) could not be opened on this device and are not shown.",
                read.unreadable
            )));
        }
        if let Some(session) = self.session.as_mut() {
            if !session.defaults_checked && !session.blocked {
                session.defaults_checked = true;
                let extra = queue_defaults(session, &self.config);
                if let Ok(extra) = extra {
                    merge_changes(&mut changes, extra);
                }
            }
            let _ = save_vault(&session.store, &session.vault);
            let _ = save_outbox(&session.store, &session.outbox);
        }
        self.answer(reply, changes);
    }

    fn dropped(&mut self, drops: Vec<FlushDrop>, planned: Outbox, reply: oneshot::Sender<Input>) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        let ids: Vec<String> = drops.iter().map(|drop| drop.id.clone()).collect();
        session.outbox = outbox_settle_sent(&session.outbox, &planned, &session.vault, &ids);
        let _ = save_outbox(&session.store, &session.outbox);
        let changes =
            Arc::make_mut(&mut session.model).update(&session.vault, &session.outbox, &ids, false);
        for notice in drops.into_iter().filter_map(|drop| drop.notice) {
            self.emit(VaultEvent::Notice(notice));
        }
        self.answer(reply, changes);
    }

    fn sent(&mut self, sent: FlushSent, planned: Outbox, reply: oneshot::Sender<Input>) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        session.vault = sent.apply(&session.vault);
        session.outbox =
            outbox_settle_sent(&session.outbox, &planned, &session.vault, &sent.settles);
        let mut ids: Vec<String> = sent.rows.iter().map(|row| row.id.clone()).collect();
        ids.extend(sent.settles.iter().cloned());
        let _ = save_vault(&session.store, &session.vault);
        let _ = save_outbox(&session.store, &session.outbox);
        let changes =
            Arc::make_mut(&mut session.model).update(&session.vault, &session.outbox, &ids, false);
        for notice in sent.notices {
            self.emit(VaultEvent::Notice(notice));
        }
        self.answer(reply, changes);
    }
}

fn fail_attachment(command: AttachmentCommand) {
    match command {
        AttachmentCommand::Fetch { reply, .. } => {
            let _ = reply.send(Err(VaultError::NotUnlocked));
        }
        AttachmentCommand::Upload { reply, .. } => {
            let _ = reply.send(Err(VaultError::NotUnlocked));
        }
        _ => {}
    }
}

fn merge_changes(into: &mut ChangeSet, more: ChangeSet) {
    into.everything |= more.everything;
    into.changes.extend(more.changes);
}

/// Queues what a new account needs: the default containers and this device's
/// label. Written once, after the first read, so a vault another device already
/// set up is not overwritten.
fn queue_defaults(session: &mut Session, config: &VaultConfig) -> Result<ChangeSet, VaultError> {
    use sealbook_core::{
        CoreAddressBookDraft, CoreBookmarkCollectionDraft, CoreCalendarDraft,
        CoreChatCollectionDraft, CoreDriveFolderDraft, CoreTaskListDraft,
    };
    let now = now_rfc3339();
    let has = |id: &uuid::Uuid| session.model.get(&id.to_string()).is_some();
    let mut writes = Vec::new();
    {
        let editor = Editor::new(&session.vault, &now);
        if !has(&DEFAULT_ADDRESS_BOOK_ID) {
            writes.push(editor.address_book(
                &DEFAULT_ADDRESS_BOOK_ID.to_string(),
                &CoreAddressBookDraft {
                    name: DEFAULT_ADDRESS_BOOK_NAME.into(),
                    ..Default::default()
                },
            )?);
        }
        if !has(&DEFAULT_CALENDAR_ID) {
            writes.push(editor.calendar(
                &DEFAULT_CALENDAR_ID.to_string(),
                &CoreCalendarDraft {
                    name: DEFAULT_CALENDAR_NAME.into(),
                    color: DEFAULT_CALENDAR_COLOR.into(),
                    ..Default::default()
                },
            )?);
        }
        if !has(&DEFAULT_NOTEBOOK_ID) {
            writes.push(editor.notebook(
                &DEFAULT_NOTEBOOK_ID.to_string(),
                &NotebookEdit::named(DEFAULT_NOTEBOOK_NAME),
            )?);
        }
        if !has(&DEFAULT_TASK_LIST_ID) {
            writes.push(editor.task_list(
                &DEFAULT_TASK_LIST_ID.to_string(),
                &CoreTaskListDraft {
                    name: DEFAULT_TASK_LIST_NAME.into(),
                    ..Default::default()
                },
            )?);
        }
        if !has(&DEFAULT_BOOKMARK_COLLECTION_ID) {
            writes.push(editor.bookmark_collection(
                &DEFAULT_BOOKMARK_COLLECTION_ID.to_string(),
                &CoreBookmarkCollectionDraft {
                    name: DEFAULT_BOOKMARK_COLLECTION_NAME.into(),
                    ..Default::default()
                },
            )?);
        }
        if !has(&DEFAULT_DRIVE_FOLDER_ID) {
            writes.push(editor.drive_folder(
                &DEFAULT_DRIVE_FOLDER_ID.to_string(),
                &CoreDriveFolderDraft {
                    name: DEFAULT_DRIVE_FOLDER_NAME.into(),
                    ..Default::default()
                },
            )?);
        }
        if !has(&DEFAULT_CHAT_COLLECTION_ID) {
            writes.push(editor.chat_collection(
                &DEFAULT_CHAT_COLLECTION_ID.to_string(),
                &CoreChatCollectionDraft {
                    name: DEFAULT_CHAT_COLLECTION_NAME.into(),
                    ..Default::default()
                },
            )?);
        }
        let labels: Vec<CoreDeviceLabelObject> = session
            .model
            .entries()
            .filter(|entry| entry.kind == CorePayloadKind::DeviceLabel)
            .map(|entry| CoreDeviceLabelObject {
                object_id: entry.id.clone(),
                payload: entry.raw.clone(),
            })
            .collect();
        if let Some(label) = device_label_ensure(
            &labels,
            session.device.device_id,
            config.device_kind,
            &config.device_platform,
        )? {
            writes.push(editor.put(&label.object_id, DEVICE_LABEL_CONTENT_TYPE, label.payload));
        }
    }
    if writes.is_empty() {
        return Ok(ChangeSet::default());
    }
    let ids = push_all(&mut session.outbox, writes);
    Ok(Arc::make_mut(&mut session.model).update(&session.vault, &session.outbox, &ids, false))
}

fn push_all(outbox: &mut Outbox, writes: Vec<PendingWrite>) -> Vec<String> {
    let mut ids = Vec::with_capacity(writes.len());
    for write in writes {
        ids.push(write.id.clone());
        *outbox = outbox_push(outbox, write);
    }
    ids
}

fn read_vault(store: &Store) -> Result<LocalVault, StoreError> {
    match store.read(VAULT_RECORD)? {
        Some(bytes) => local_vault_read(&String::from_utf8_lossy(&bytes))
            .map_err(|_| StoreError::Corrupt(VAULT_RECORD.to_string())),
        None => Ok(LocalVault::default()),
    }
}

fn read_outbox(store: &Store) -> Result<Outbox, StoreError> {
    match store.read(OUTBOX_RECORD)? {
        Some(bytes) => outbox_read(&String::from_utf8_lossy(&bytes))
            .map_err(|_| StoreError::Corrupt(OUTBOX_RECORD.to_string())),
        None => Ok(Outbox::default()),
    }
}

fn save_pin(store: &Store, pin: Option<&CertificateDer<'_>>) -> Result<(), StoreError> {
    match pin {
        Some(cert) => store.write(PIN_RECORD, cert.as_ref()),
        None => store.remove(PIN_RECORD),
    }
}

fn save_vault(store: &Store, vault: &LocalVault) -> Result<(), StoreError> {
    store.write(VAULT_RECORD, local_vault_write(vault).as_bytes())
}

fn save_outbox(store: &Store, outbox: &Outbox) -> Result<(), StoreError> {
    store.write(OUTBOX_RECORD, outbox_write(outbox).as_bytes())
}
