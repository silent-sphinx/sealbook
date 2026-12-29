//! The on-device vault for desktop hosts.
//!
//! A host (the Slint app) talks to one [`VaultHandle`]. Behind it a
//! `sealbook-vault` thread runs a current-thread tokio runtime with two tasks:
//!
//! - the **StateActor** owns the device's copy of the vault, the outbox and the
//!   typed [`VaultModel`]. It never waits on the network: an edit is queued,
//!   saved and shown at once.
//! - the **NetWorker** owns the [`SealbookClient`] and runs rounds (catch up,
//!   plan, send, settle) when something asks for one.
//!
//! The host never blocks on either. Commands return a [`Reply`], a oneshot
//! receiver to await inside `slint::spawn_local`, and everything the vault
//! volunteers arrives as a [`VaultEvent`] through the sink given to
//! [`VaultHandle::spawn`], which the host forwards with
//! `slint::invoke_from_event_loop`.

pub mod attachment_sweep;
pub mod attachments;
pub mod calendar;
pub mod chats;
pub mod contact_merge;
pub mod drive_names;
pub mod edits;
pub mod hardware;
pub mod model;
pub mod store;
pub mod transfers;
pub mod trash;

mod net;
mod quarantine;
mod sessions;
mod state;
mod unfinished;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sealbook_client::{ClientError, LocalState};
use sealbook_core::{CoreDeviceKind, CoreError, PendingWrite};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use model::{Change, ChangeKind, ChangeSet, Entry, Item, VaultModel};
pub use quarantine::quarantine;
pub use store::{AccountEntry, StoreError};

/// How long a result takes to arrive: await it inside `slint::spawn_local`.
pub type Reply<T> = oneshot::Receiver<T>;

/// How rounds are paced. The defaults are the product's; tests shorten them.
#[derive(Clone, Debug)]
pub struct Timing {
    /// After an edit, how long to wait for more before syncing.
    pub debounce: Duration,
    /// How often to try while writes are waiting.
    pub pending_poll: Duration,
    /// How often to look for other devices' changes when nothing is waiting.
    pub idle_poll: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            debounce: Duration::from_secs(1),
            pending_poll: Duration::from_secs(60),
            idle_poll: Duration::from_secs(300),
        }
    }
}

/// The server certificate to trust instead of the web roots, for a pinned or
/// self-hosted server. Shared, so the host can change it after the vault is
/// running, for example once a person has chosen to trust a server.
///
/// The host sets what to sign in with before an unlock or an adoption. A pin
/// saved with the account takes its place at unlock, unless the host's came
/// from [`ServerTrust::accept`].
#[derive(Clone, Default)]
pub struct ServerTrust(std::sync::Arc<std::sync::RwLock<Trusted>>);

#[derive(Default)]
struct Trusted {
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    /// A person chose it, and it is not saved with the account yet.
    accepted: bool,
}

impl ServerTrust {
    pub fn new(pinned: Option<rustls_pki_types::CertificateDer<'static>>) -> Self {
        let trust = Self::default();
        trust.set(pinned);
        trust
    }

    pub fn get(&self) -> Option<rustls_pki_types::CertificateDer<'static>> {
        self.0
            .read()
            .ok()
            .and_then(|trusted| trusted.pinned.clone())
    }

    /// Trusts `pinned` without saving it with any account.
    pub fn set(&self, pinned: Option<rustls_pki_types::CertificateDer<'static>>) {
        self.replace(pinned, false);
    }

    /// As [`ServerTrust::set`] for a person's answer, which the next unlock or
    /// adoption saves with the account. `None` drops the account's pin.
    pub fn accept(&self, pinned: Option<rustls_pki_types::CertificateDer<'static>>) {
        self.replace(pinned, true);
    }

    fn accepted(&self) -> Option<Option<rustls_pki_types::CertificateDer<'static>>> {
        let trusted = self.0.read().ok()?;
        trusted.accepted.then(|| trusted.pinned.clone())
    }

    fn replace(&self, pinned: Option<rustls_pki_types::CertificateDer<'static>>, accepted: bool) {
        if let Ok(mut trusted) = self.0.write() {
            *trusted = Trusted { pinned, accepted };
        }
    }
}

pub struct VaultConfig {
    pub data_root: PathBuf,
    pub pinned_certificate: ServerTrust,
    pub device_kind: CoreDeviceKind,
    /// The platform line stored in this device's label ("macOS", ...).
    pub device_platform: String,
    /// The device's security chip, for hosts that have one. Accounts are then
    /// protected by it as well as by the password.
    pub hardware: hardware::Hardware,
    pub timing: Timing,
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("no account is unlocked")]
    NotUnlocked,
    #[error("this device has to sign in to the account before it can be saved here")]
    NotSignedIn,
    #[error("an account is already unlocked")]
    AlreadyUnlocked,
    #[error("the vault is busy with a key change; try again in a moment")]
    EditsBlocked,
    #[error("{0} item(s) cannot be opened on this device, so nothing was deleted")]
    Unopened(u64),
    #[error("{0} photo or file reference(s) could not be read, so no stored files were deleted")]
    UnreadReferences(u64),
    #[error("you are offline and nothing is saved on this device yet")]
    OfflineAndEmpty,
    #[error("this device does not trust the server's certificate, and nothing is saved on this device yet")]
    UntrustedCertificate,
    #[error("the server could not be reached; some changes are still waiting to be sent")]
    NotSynced,
    #[error("syncing has stopped on this device, so it cannot add another one")]
    SyncStopped,
    #[error("there is no pairing to carry on with; start again on the new device")]
    PairingGone,
    #[error("the server did not answer in time")]
    NoAnswer,
    #[error("{0}")]
    File(String),
    #[error("the vault has shut down")]
    Gone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncStatus {
    /// No round has run yet in this session.
    Starting,
    Syncing,
    /// The last round finished and nothing is waiting.
    Synced,
    /// The server could not be reached. Edits are saved and wait.
    Offline,
    /// Sync stopped and will not resume on its own: a manifest check failed, or
    /// the server speaks another protocol. The message says what.
    Halted(String),
    /// Sync stopped because the server's certificate is not one this device
    /// trusts. [`VaultHandle::trust_certificate`] carries on once a person has
    /// accepted the new one.
    Untrusted,
}

#[derive(Clone, Debug)]
pub enum VaultEvent {
    /// The model changed. `changes` says which rows, for views that redraw only
    /// those.
    Snapshot {
        model: Arc<VaultModel>,
        changes: ChangeSet,
        /// Writes waiting for the server.
        pending: usize,
        /// Writes the server refused, kept for the person to see.
        failed: usize,
    },
    Sync(SyncStatus),
    /// Something to tell the person, such as a conflicted copy being kept.
    Notice(String),
    /// The session expired, the password changed elsewhere, or this device was
    /// removed from the account: ask for the password and call
    /// [`VaultHandle::reconnect`], which fails for a removed device. Saved data
    /// stays readable meanwhile.
    SignInNeeded,
    /// The account owes a key rotation before it can sync. `upgrade` is a
    /// protocol upgrade, otherwise an unfinished recovery.
    RotationOwed {
        upgrade: bool,
    },
    /// A drive transfer started, moved on, stopped or finished.
    Transfer(transfers::TransferInfo),
    /// What [`VaultHandle::save_device_settings`] last kept for this account, or
    /// `None` when nothing readable is there. Sent once as a session starts,
    /// ahead of its first [`Self::Snapshot`].
    DeviceSettings(Option<Vec<u8>>),
    /// The vault locked: keys are wiped and the model is empty.
    Locked,
}

pub type EventSink = Arc<dyn Fn(VaultEvent) + Send + Sync>;

/// What an edit closure sees.
pub struct EditContext<'a> {
    pub editor: edits::Editor<'a>,
    pub model: &'a VaultModel,
    pub now: &'a str,
}

pub type EditFn = Box<dyn FnOnce(&EditContext<'_>) -> Result<Vec<PendingWrite>, CoreError> + Send>;

/// The two ends of the check that stands between a new recovery phrase and the
/// rotation that installs it.
pub struct PhraseGate {
    /// Called once, on the vault's thread, with the phrase that would replace
    /// the old one. It must not wait.
    pub show: Box<dyn FnOnce(Zeroizing<String>) + Send>,
    /// `true` once the person has shown they wrote the phrase down. `false`, or
    /// the sender dropping (a lock does that), abandons the rotation.
    pub verdict: oneshot::Receiver<bool>,
}

impl std::fmt::Debug for PhraseGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhraseGate")
    }
}

/// Operations that change keys. Each flushes the outbox first, holds edits back
/// while it runs, and reads the whole vault again afterwards.
#[derive(Debug)]
pub enum KeyChange {
    /// Rotate the collection key, revoking `revoke` along the way. The server
    /// wants a recent login for this and for `ChangePhrase`, so call
    /// [`VaultHandle::reconnect`] first.
    Rotate {
        revoke: Vec<Uuid>,
    },
    ChangePhrase,
    /// A rotation (revoking `revoke`, possibly nobody) that shows the new
    /// recovery phrase through `gate` and waits for the person to prove they
    /// wrote it down before anything is posted. Declining leaves the account as
    /// it was and fails with [`ClientError::Declined`].
    ///
    /// Signs in with `password` before the phrase is shown, so a wrong one is
    /// refused early, and again once it is confirmed: the server wants a recent
    /// login, and writing the phrase down can take longer than that allows.
    Confirmed {
        revoke: Vec<Uuid>,
        password: Zeroizing<String>,
        gate: PhraseGate,
    },
    /// Returns nothing; the vault's local records are sealed under the new
    /// password afterwards.
    ChangePassword {
        current: Zeroizing<String>,
        new: Zeroizing<String>,
    },
    /// Returns nothing; the vault's local records are sealed under the new
    /// name afterwards, and `accounts.json` follows.
    ChangeUsername {
        new: String,
        password: Zeroizing<String>,
    },
}

/// Account work that needs the server but changes no keys.
pub(crate) enum AccountRequest {
    Devices {
        reply: oneshot::Sender<Result<DeviceRoster, VaultError>>,
    },
    Export {
        reply: oneshot::Sender<Result<AccountExport, VaultError>>,
    },
    Import {
        objects: Vec<sealbook_client::ExportedObject>,
        overwrite: bool,
        reply: oneshot::Sender<Result<ImportOutcome, VaultError>>,
    },
    Delete {
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    SweepTrash {
        reply: oneshot::Sender<Result<usize, VaultError>>,
    },
    SweepAttachments {
        reply: oneshot::Sender<Result<Option<usize>, VaultError>>,
    },
    /// Which of `ids` nothing in the account names, read like a sweep.
    UnusedAttachments {
        ids: Vec<Uuid>,
        reply: oneshot::Sender<Result<Vec<Uuid>, VaultError>>,
    },
    PairRespond {
        code: Zeroizing<String>,
        reply: oneshot::Sender<Result<Uuid, VaultError>>,
    },
    PairPoll {
        pair_id: Uuid,
        reply: oneshot::Sender<Result<Option<PairRequest>, VaultError>>,
    },
    PairApprove {
        pair_id: Uuid,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    PairCancel,
    EndSession {
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
}

impl AccountRequest {
    pub(crate) fn fail(self, error: VaultError) {
        match self {
            Self::Devices { reply } => drop(reply.send(Err(error))),
            Self::Export { reply } => drop(reply.send(Err(error))),
            Self::Import { reply, .. } => drop(reply.send(Err(error))),
            Self::Delete { reply, .. } => drop(reply.send(Err(error))),
            Self::SweepTrash { reply } => drop(reply.send(Err(error))),
            Self::SweepAttachments { reply } => drop(reply.send(Err(error))),
            Self::UnusedAttachments { reply, .. } => drop(reply.send(Err(error))),
            Self::PairRespond { reply, .. } => drop(reply.send(Err(error))),
            Self::PairPoll { reply, .. } => drop(reply.send(Err(error))),
            Self::PairApprove { reply, .. } => drop(reply.send(Err(error))),
            Self::PairCancel => {}
            Self::EndSession { reply } => drop(reply.send(Err(error))),
        }
    }

    /// Whether a sync should follow. A pairing is polled every second, which is
    /// far more often than the vault should sync.
    pub(crate) fn wants_sync(&self) -> bool {
        !matches!(
            self,
            Self::PairPoll { .. } | Self::PairCancel | Self::EndSession { .. }
        )
    }
}

/// The ids on the account's verified roster, and which one is this device.
#[derive(Clone, Debug)]
pub struct DeviceRoster {
    pub current: uuid::Uuid,
    pub devices: Vec<uuid::Uuid>,
}

/// The account as an export file names it, and everything it holds.
pub struct AccountExport {
    pub account: sealbook_core::CoreExportAccount,
    pub vault: sealbook_client::ExportedVault,
}

/// A device asking to join the account, once it has proved it holds the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairRequest {
    /// What the device says it is, which may be empty.
    pub description: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportOutcome {
    pub imported: usize,
    /// Objects the account already holds, left alone without `overwrite`.
    pub skipped: usize,
}

/// What a key change gives back: the new recovery phrase, when it issued one.
#[derive(Debug, Default)]
pub struct KeyChanged {
    pub recovery_phrase: Option<Zeroizing<String>>,
}

pub(crate) enum Command {
    Unlock {
        account: AccountEntry,
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<AccountEntry, VaultError>>,
    },
    /// An account this device has just registered or been paired into.
    Adopt {
        state: Box<LocalState>,
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<AccountEntry, VaultError>>,
    },
    Edit {
        build: EditFn,
        reply: oneshot::Sender<Result<ChangeSet, VaultError>>,
    },
    SyncNow,
    Focus,
    Reconnect {
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    TrustCertificate {
        pinned: Option<rustls_pki_types::CertificateDer<'static>>,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    CertificatePinned {
        reply: oneshot::Sender<bool>,
    },
    ForgetCertificate {
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    KeyChange {
        change: KeyChange,
        reply: oneshot::Sender<Result<KeyChanged, VaultError>>,
    },
    Account(AccountRequest),
    CheckPassword {
        password: Zeroizing<String>,
        reply: oneshot::Sender<bool>,
    },
    Model {
        reply: oneshot::Sender<Option<Arc<VaultModel>>>,
    },
    SaveDrafts {
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    TakeDrafts {
        reply: oneshot::Sender<Result<Option<Vec<u8>>, VaultError>>,
    },
    SaveDeviceSettings {
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    Attachment(attachments::AttachmentCommand),
    Transfer(transfers::TransferCommand),
    EndSavedSessions {
        account_id: Uuid,
        reply: oneshot::Sender<Result<(), VaultError>>,
    },
    /// Wipes keys and the model, keeping the files.
    Lock {
        reply: oneshot::Sender<()>,
    },
    Shutdown,
}

/// The host's end of the vault. Cheap to clone; every method returns at once.
#[derive(Clone)]
pub struct VaultHandle {
    commands: mpsc::UnboundedSender<Command>,
    thread: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl VaultHandle {
    /// Starts the vault thread. `sink` is called from it, so it must be cheap and
    /// must not block: forward to the UI thread and return.
    pub fn spawn(config: VaultConfig, sink: EventSink) -> Self {
        let (commands, inbox) = mpsc::unbounded_channel();
        // Held weakly: a transfer must not keep the vault running once the
        // host has dropped every handle.
        let own = commands.downgrade();
        let thread = std::thread::Builder::new()
            .name("sealbook-vault".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a tokio runtime");
                // The client's futures are not `Send` (rotation holds a callback across an
                // await), so both tasks run on this thread's local set.
                let local = tokio::task::LocalSet::new();
                runtime.block_on(local.run_until(state::run(Arc::new(config), sink, inbox, own)));
            })
            .expect("the vault thread starts");
        Self {
            commands,
            thread: Arc::new(std::sync::Mutex::new(Some(thread))),
        }
    }

    fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Reply<T> {
        let (reply, receiver) = oneshot::channel();
        // A closed inbox drops `reply`, which the receiver reports as an error.
        let _ = self.commands.send(command(reply));
        receiver
    }

    /// Opens a saved account: the saved data shows at once, then the vault signs
    /// in and catches up. The password is not kept past the sign-in.
    pub fn unlock(
        &self,
        account: AccountEntry,
        password: String,
    ) -> Reply<Result<AccountEntry, VaultError>> {
        self.ask(|reply| Command::Unlock {
            account,
            password: Zeroizing::new(password),
            reply,
        })
    }

    /// Takes over an account this device has just registered or paired into. A
    /// paired device has to sign in first, which is when it learns the account's
    /// id: accounts saved without one would share a folder.
    pub fn adopt(
        &self,
        state: LocalState,
        password: String,
    ) -> Reply<Result<AccountEntry, VaultError>> {
        self.ask(|reply| Command::Adopt {
            state: Box::new(state),
            password: Zeroizing::new(password),
            reply,
        })
    }

    /// Runs `build` against the current model and queues the writes it returns.
    /// The edit is saved and shown before the reply arrives; sending is later.
    pub fn edit(
        &self,
        build: impl FnOnce(&EditContext<'_>) -> Result<Vec<PendingWrite>, CoreError> + Send + 'static,
    ) -> Reply<Result<ChangeSet, VaultError>> {
        self.ask(|reply| Command::Edit {
            build: Box::new(build),
            reply,
        })
    }

    pub fn sync_now(&self) {
        let _ = self.commands.send(Command::SyncNow);
    }

    /// The window gained focus: look for other devices' changes now.
    pub fn focus(&self) {
        let _ = self.commands.send(Command::Focus);
    }

    /// Signs in again after [`VaultEvent::SignInNeeded`].
    pub fn reconnect(&self, password: String) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::Reconnect {
            password: Zeroizing::new(password),
            reply,
        })
    }

    /// Trusts `pinned` for the server from now on, or the public authorities
    /// alone for `None`, saves that with the account, and carries on syncing if an untrusted certificate
    /// stopped it. The session is kept, so no password is needed unless it has
    /// expired, which [`VaultEvent::SignInNeeded`] then says.
    pub fn trust_certificate(
        &self,
        pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    ) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::TrustCertificate { pinned, reply })
    }

    /// Whether a certificate is pinned for the account. False while locked.
    pub fn certificate_pinned(&self) -> Reply<bool> {
        self.ask(|reply| Command::CertificatePinned { reply })
    }

    /// Drops the saved pin. The running session keeps the certificate it
    /// connected with, and the next unlock uses the public authorities.
    pub fn forget_certificate(&self) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::ForgetCertificate { reply })
    }

    /// Whether `password` is this account's, checked on this device. For
    /// steps such as an export that should not take one click on a session
    /// someone else is sitting at. False while locked.
    pub fn check_password(&self, password: String) -> Reply<bool> {
        self.ask(|reply| Command::CheckPassword {
            password: Zeroizing::new(password),
            reply,
        })
    }

    pub fn key_change(&self, change: KeyChange) -> Reply<Result<KeyChanged, VaultError>> {
        self.ask(|reply| Command::KeyChange { change, reply })
    }

    /// The devices that hold this account's key. Their names live in the model.
    pub fn devices(&self) -> Reply<Result<DeviceRoster, VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::Devices { reply }))
    }

    /// Answers the pairing code a new device shows, typed or scanned, and gives
    /// the pairing's id to poll with [`VaultHandle::pair_poll`]. One pairing is
    /// held at a time, and its secrets stay in the vault.
    pub fn pair_respond(&self, code: String) -> Reply<Result<Uuid, VaultError>> {
        self.ask(|reply| {
            Command::Account(AccountRequest::PairRespond {
                code: Zeroizing::new(code),
                reply,
            })
        })
    }

    /// Asks once whether the new device has replied. `None` is not yet, and any
    /// error ends the pairing.
    pub fn pair_poll(&self, pair_id: Uuid) -> Reply<Result<Option<PairRequest>, VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::PairPoll { pair_id, reply }))
    }

    /// Gives the account's key to the device [`VaultHandle::pair_poll`] showed.
    /// The server wants a recent login, so call [`VaultHandle::reconnect`] first.
    /// A failure keeps the pairing, so it can be tried again.
    pub fn pair_approve(&self, pair_id: Uuid) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::PairApprove { pair_id, reply }))
    }

    /// Gives up on the pairing held, if any, including one whose answer is still
    /// on its way. Best effort: the server drops it when it expires.
    pub fn pair_cancel(&self) {
        let _ = self
            .commands
            .send(Command::Account(AccountRequest::PairCancel));
    }

    /// Everything the account holds, read from the server so that content types
    /// the model does not parse are included. Waiting writes are sent first.
    pub fn export_account(&self) -> Reply<Result<AccountExport, VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::Export { reply }))
    }

    /// Writes exported objects back under their own ids. Without `overwrite`,
    /// ids the account already holds are left alone.
    pub fn import_account(
        &self,
        objects: Vec<sealbook_client::ExportedObject>,
        overwrite: bool,
    ) -> Reply<Result<ImportOutcome, VaultError>> {
        self.ask(|reply| {
            Command::Account(AccountRequest::Import {
                objects,
                overwrite,
                reply,
            })
        })
    }

    /// Deletes for good whatever has been in the trash past the retention
    /// period, and answers with how many objects that is once the deletes are
    /// queued. Waiting writes are sent and the whole vault is read from the
    /// server first, so nothing goes on the word of a stale copy: offline is
    /// [`VaultError::NotSynced`], and a vault with an item this device cannot
    /// open is [`VaultError::Unopened`], since that item may sit inside
    /// something about to go.
    pub fn sweep_trash(&self) -> Reply<Result<usize, VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::SweepTrash { reply }))
    }

    /// Deletes at the server the stored photos and files no note or contact
    /// names any more, trashed ones included, at most once a day per device and
    /// account. Answers `None` when the last sweep was under a day ago, else how
    /// many were deleted. Core keeps anything uploaded in the last two days,
    /// since an upload is stored before the item that names it.
    ///
    /// Reads like [`Self::sweep_trash`]: offline is [`VaultError::NotSynced`],
    /// an item this device cannot open is [`VaultError::Unopened`], and an
    /// attachment entry it cannot read is [`VaultError::UnreadReferences`].
    pub fn sweep_attachments(&self) -> Reply<Result<Option<usize>, VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::SweepAttachments { reply }))
    }

    /// Deletes the account from the server. The saved copy on this device stays:
    /// lock and remove it afterwards.
    pub fn delete_account(&self, password: String) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| {
            Command::Account(AccountRequest::Delete {
                password: Zeroizing::new(password),
                reply,
            })
        })
    }

    /// Ends this device's session at the server and stops syncing, for signing
    /// out. The request is queued ahead of a [`Self::lock`] called straight
    /// after, so a caller need not wait for the reply to lock. Offline, or with
    /// no answer in a few seconds, the session is left to expire.
    pub fn end_session(&self) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::Account(AccountRequest::EndSession { reply }))
    }

    /// Ends every session this device still has with an account, for signing out
    /// of one that is locked. It needs neither the password nor the server: what
    /// cannot be sent now is kept outside the account's folder and sent later,
    /// after a restart too. Call it before removing that folder. Answers once
    /// that is saved, not once the server has been told.
    pub fn end_saved_sessions(&self, account_id: Uuid) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::EndSavedSessions { account_id, reply })
    }

    /// An attachment's bytes, from the encrypted cache or the server, checked
    /// against the hash its note committed to. Runs on its own connection, so it
    /// does not wait behind a sync.
    pub fn attachment(
        &self,
        reference: sealbook_client::UploadedAttachment,
    ) -> Reply<Result<Vec<u8>, VaultError>> {
        let (reply, receiver) = oneshot::channel();
        let _ = self
            .commands
            .send(Command::Attachment(attachments::AttachmentCommand::Fetch {
                reference: Box::new(reference),
                reply,
            }));
        receiver
    }

    /// Encrypts and uploads `data`, returning the reference a note stores.
    pub fn upload_attachment(
        &self,
        data: Vec<u8>,
    ) -> Reply<Result<sealbook_client::UploadedAttachment, VaultError>> {
        let (reply, receiver) = oneshot::channel();
        let _ = self.commands.send(Command::Attachment(
            attachments::AttachmentCommand::Upload { data, reply },
        ));
        receiver
    }

    /// Deletes a stored attachment at the server and from the local cache.
    /// Write the record that stops referring to it first, so a failure here
    /// leaves an orphan for a sweep rather than a record pointing at nothing.
    pub fn delete_attachment(&self, id: uuid::Uuid) -> Reply<Result<(), VaultError>> {
        let (reply, receiver) = oneshot::channel();
        let _ = self.commands.send(Command::Attachment(
            attachments::AttachmentCommand::Delete { id, reply },
        ));
        receiver
    }

    fn transfer<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> transfers::TransferCommand,
    ) -> Reply<T> {
        self.ask(|reply| Command::Transfer(command(reply)))
    }

    /// Queues a file for the drive and answers with the transfer's id once it is
    /// saved to resume. The file is read a chunk at a time, so its size is only
    /// limited by the server's per-file ceiling. The `DriveFile` is written once
    /// the bytes are stored, and an upload cut short resumes after a restart.
    pub fn drive_upload(&self, request: transfers::DriveUpload) -> Reply<Result<Uuid, VaultError>> {
        self.transfer(|reply| transfers::TransferCommand::Upload {
            request: Box::new(request),
            reply,
        })
    }

    /// Resumes a transfer that stopped with an error.
    pub fn drive_retry(&self, id: Uuid) {
        let _ = self
            .commands
            .send(Command::Transfer(transfers::TransferCommand::Retry { id }));
    }

    /// Stops a transfer. A cancelled upload gives its place at the server back.
    pub fn drive_cancel(&self, id: Uuid) {
        let _ = self
            .commands
            .send(Command::Transfer(transfers::TransferCommand::Cancel { id }));
    }

    /// Cancels every upload, whether waiting, running or failed.
    pub fn drive_cancel_uploads(&self) {
        let _ = self
            .commands
            .send(Command::Transfer(transfers::TransferCommand::CancelUploads));
    }

    /// Saves a file or opens a copy of it: decrypted a chunk at a time and
    /// checked against its hash before it is given a name, so a failed or
    /// withheld download leaves nothing behind. Answers with where it landed.
    pub fn drive_download(
        &self,
        name: String,
        reference: sealbook_client::UploadedAttachment,
        target: transfers::DownloadTarget,
    ) -> Reply<Result<PathBuf, VaultError>> {
        self.drive_download_as(Uuid::new_v4(), name, reference, target)
    }

    /// [`Self::drive_download`] with the transfer's id chosen by the host, which
    /// can then tell its events apart. One that failed is forgotten here, so it
    /// is tried again by asking once more under the same id.
    pub fn drive_download_as(
        &self,
        id: Uuid,
        name: String,
        reference: sealbook_client::UploadedAttachment,
        target: transfers::DownloadTarget,
    ) -> Reply<Result<PathBuf, VaultError>> {
        self.transfer(|reply| transfers::TransferCommand::Download {
            id,
            name,
            reference: Box::new(reference),
            target,
            reply,
        })
    }

    /// The first `max` bytes of a file for a preview. Every chunk is authentic,
    /// but the whole file is not checked, so this is never a complete file.
    pub fn drive_preview(
        &self,
        reference: sealbook_client::UploadedAttachment,
        max: usize,
    ) -> Reply<Result<Vec<u8>, VaultError>> {
        self.transfer(|reply| transfers::TransferCommand::Preview {
            reference: Box::new(reference),
            max,
            reply,
        })
    }

    /// What this device holds of the files it has downloaded, which is what can
    /// be opened without the server.
    pub fn drive_held(&self) -> Reply<Result<transfers::HeldFiles, VaultError>> {
        self.transfer(|reply| transfers::TransferCommand::Held { reply })
    }

    /// What the account stores and may store.
    pub fn attachment_usage(
        &self,
    ) -> Reply<Result<sealbook_protocol::AttachmentUsageResponse, VaultError>> {
        self.transfer(|reply| transfers::TransferCommand::Usage { reply })
    }

    /// Keeps the forms the person has open, sealed on this device, so that the
    /// next unlock can offer them back after a lock or a quit. Empty `bytes`
    /// clear what was kept. Send it before [`Self::lock`] or [`Self::shutdown`].
    pub fn save_drafts(&self, bytes: Vec<u8>) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::SaveDrafts { bytes, reply })
    }

    /// What [`Self::save_drafts`] kept, removed as it is returned.
    pub fn take_drafts(&self) -> Reply<Result<Option<Vec<u8>>, VaultError>> {
        self.ask(|reply| Command::TakeDrafts { reply })
    }

    /// Keeps the host's settings for this device, sealed with the account's
    /// records. They come back as [`VaultEvent::DeviceSettings`].
    pub fn save_device_settings(&self, bytes: Vec<u8>) -> Reply<Result<(), VaultError>> {
        self.ask(|reply| Command::SaveDeviceSettings { bytes, reply })
    }

    /// The current model, or `None` when locked.
    pub fn model(&self) -> Reply<Option<Arc<VaultModel>>> {
        self.ask(|reply| Command::Model { reply })
    }

    pub fn lock(&self) -> Reply<()> {
        self.ask(|reply| Command::Lock { reply })
    }

    /// Saves, stops the thread and waits for it. Call after the UI loop ends: the
    /// vault cannot tell the loop has gone, because `invoke_from_event_loop` keeps
    /// returning `Ok` after it.
    pub fn shutdown(&self) {
        let _ = self.commands.send(Command::Shutdown);
        if let Some(thread) = self.thread.lock().ok().and_then(|mut slot| slot.take()) {
            let _ = thread.join();
        }
    }
}
