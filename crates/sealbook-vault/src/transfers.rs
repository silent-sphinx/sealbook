//! Drive transfers: uploads and downloads of files too large to hold in memory.
//!
//! One worker runs beside the net and attachment workers, so a 4 GiB upload
//! never stalls a photo fetch. Each transfer is its own local task with a client
//! of its own, and cancelling one aborts that task between two awaits.
//!
//! **Uploads survive a restart.** A queued upload is kept as a record sealed
//! under the account's key (path, the plan with the file's key, and what the file
//! looked like when it was queued). The next unlock resumes it from the chunks the
//! server already holds. Nothing here writes the plan unsealed.
//!
//! **An identical file is not stored twice.** An upload whose folder already has
//! a file of the same name and content finishes as skipped. One of the same name
//! and other content is numbered: see [`crate::drive_names`].
//!
//! **Message imports are queued here too**, one at a time, and resume the same
//! way: see [`crate::chats`].
//!
//! **Downloads are cached as the server holds them.** Each chunk is kept as the
//! nonce and ciphertext that arrived, and is opened with the file's key on every
//! read, so a tampered or stale cache file fails to open and is fetched again.
//! The cache is only ever a copy.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sealbook_client::{
    file_part, verify_download, ChunkSource, LocalState, SealbookClient, SealedChunk,
    UploadedAttachment,
};
use sealbook_core::{
    free_file_name, is_numbered_file_name, safe_file_name, AttachmentPlan, CoreDriveFileDraft,
    CoreNoteAttachment,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::chats::delete;
use crate::chats::import::{self, ImportRecord, StoredMedia};
use crate::chats::read::{self, Reader, Transcripts};
use crate::chats::{ChatCommand, Thumbnailer};
use crate::drive_names::keep_apart;
use crate::model::VaultModel;
use crate::quarantine;
use crate::store::{create_private_dir, exclude_from_backups, write_private, BlobSealer};
use crate::unfinished::{self, Unfinished};
use crate::{Command, EventSink, VaultError, VaultEvent};

/// The default budget for downloaded chunks kept on this device.
pub const CACHE_BUDGET: u64 = 1024 * 1024 * 1024;

/// How many uploads run together. A small file is mostly waiting for answers, so
/// others fit beside it. One of several chunks fills the connection by itself, so
/// only one of those runs at a time.
const UPLOADS_AT_ONCE: usize = 3;

pub(crate) const QUEUE_RECORD: &str = "transfers.sbx";
pub(crate) const IMPORT_RECORD: &str = "chat-imports.sbx";
const OPEN_DIR: &str = "open";
const CACHE_DIR: &str = "drive-cache";
/// How often a decrypted copy that would not go is tried again.
const WIPE_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
    /// A message archive import. Its progress counts messages and files, not
    /// chunks.
    Import,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferState {
    Queued,
    Running,
    /// Stopped with a reason. An upload keeps its place on the server and can be
    /// resumed with [`crate::VaultHandle::drive_retry`] or cancelled.
    Failed(String),
    Done,
    /// The folder already holds this file, so nothing was uploaded.
    Skipped,
    Cancelled,
}

/// A transfer as the host shows it. Sent whenever it changes, progress at most a
/// few times a second.
#[derive(Clone, Debug, PartialEq)]
pub struct TransferInfo {
    pub id: Uuid,
    pub direction: Direction,
    pub name: String,
    pub bytes_total: u64,
    pub chunks_done: u32,
    pub chunks_total: u32,
    pub state: TransferState,
}

/// A file to put in the drive.
#[derive(Clone, Debug)]
pub struct DriveUpload {
    pub path: PathBuf,
    pub folder_id: String,
    /// Shown in the drive. The file's own name when `None`.
    pub name: Option<String>,
    pub mime_type: String,
    /// A small thumbnail the host made, stored as a second blob.
    pub preview: Option<DrivePreview>,
}

#[derive(Clone, Debug)]
pub struct DrivePreview {
    pub bytes: Vec<u8>,
    pub mime_type: String,
    pub width: u32,
    pub height: u32,
}

/// Where a download is written, and under what rules.
#[derive(Clone, Debug)]
pub enum DownloadTarget {
    /// A file the person asked to keep, in a folder they chose.
    Export {
        dir: PathBuf,
        /// When its content last changed, as stored, which the copy is dated with.
        modified_at: Option<String>,
    },
    /// A copy to open in another program: in a private folder that is wiped on
    /// lock, quit and start-up, whether or not the account is unlocked again.
    Open,
}

pub(crate) enum TransferCommand {
    Session {
        state: Box<LocalState>,
        account_dir: PathBuf,
        sealer: BlobSealer,
        pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    },
    End,
    Trust {
        pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    },
    Upload {
        request: Box<DriveUpload>,
        reply: oneshot::Sender<Result<Uuid, VaultError>>,
    },
    Retry {
        id: Uuid,
    },
    Cancel {
        id: Uuid,
    },
    CancelUploads,
    Download {
        id: Uuid,
        name: String,
        reference: Box<UploadedAttachment>,
        target: DownloadTarget,
        reply: oneshot::Sender<Result<PathBuf, VaultError>>,
    },
    Preview {
        reference: Box<UploadedAttachment>,
        max: usize,
        reply: oneshot::Sender<Result<Vec<u8>, VaultError>>,
    },
    Held {
        reply: oneshot::Sender<Result<HeldFiles, VaultError>>,
    },
    Usage {
        reply: oneshot::Sender<Result<sealbook_protocol::AttachmentUsageResponse, VaultError>>,
    },
    Chat(ChatCommand),
}

impl TransferCommand {
    /// What the worker keeps across locks, so it is taken while locked too.
    pub(crate) fn outlives_session(&self) -> bool {
        matches!(self, Self::Chat(ChatCommand::Thumbnailer(_)))
    }

    pub(crate) fn fail(self, error: VaultError) {
        match self {
            Self::Upload { reply, .. } => drop(reply.send(Err(error))),
            Self::Download { reply, .. } => drop(reply.send(Err(error))),
            Self::Preview { reply, .. } => drop(reply.send(Err(error))),
            Self::Held { reply } => drop(reply.send(Err(error))),
            Self::Usage { reply } => drop(reply.send(Err(error))),
            Self::Chat(command) => command.fail(error),
            _ => {}
        }
    }
}

/// What an upload needs to carry on after a restart.
#[derive(Clone, Serialize, Deserialize)]
struct UploadRecord {
    id: Uuid,
    /// The id the file will have in the vault, drawn once so a retry cannot
    /// create it twice.
    file_id: String,
    path: PathBuf,
    folder_id: String,
    name: String,
    mime_type: String,
    size: u64,
    modified: (u64, u32),
    plan: AttachmentPlan,
    preview: Option<PreviewRecord>,
    /// Set once the blobs are committed, so only the vault write is left.
    stored: Option<StoredBlobs>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PreviewRecord {
    bytes_b64: String,
    mime_type: String,
    width: u32,
    height: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredBlobs {
    file: UploadedAttachment,
    preview: Option<UploadedAttachment>,
}

pub(crate) enum Internal {
    /// An import began or finished sending a file.
    Reserved {
        id: Uuid,
        attachment: Uuid,
        held: bool,
    },
    /// An import stored a file it will not want to read again.
    Inline {
        id: Uuid,
        name: String,
        media: Box<StoredMedia>,
    },
    Progress {
        id: Uuid,
        done: u32,
        total: u32,
    },
    Stored {
        id: Uuid,
        blobs: StoredBlobs,
    },
    Finished {
        id: Uuid,
        /// The state a successful transfer ends in.
        result: Result<TransferState, VaultError>,
    },
}

struct Live {
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    account_dir: PathBuf,
    sealer: BlobSealer,
}

struct Job {
    info: TransferInfo,
    /// Set from the start until the result is handled, which is a little after
    /// the task itself ends.
    abort: Option<AbortHandle>,
    last_emit: Instant,
}

/// Reports a transfer that panicked, which would otherwise hold its place for
/// good. A cancelled one is not reported: after a lock and unlock its id can
/// belong to a transfer that has started again.
struct ReportPanic {
    id: Uuid,
    internal: mpsc::UnboundedSender<Internal>,
}

impl Drop for ReportPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.internal.send(Internal::Finished {
                id: self.id,
                result: Err(VaultError::File("the transfer stopped unexpectedly".into())),
            });
        }
    }
}

struct DownloadWork {
    reference: UploadedAttachment,
    name: String,
    target: DownloadTarget,
    reply: oneshot::Sender<Result<PathBuf, VaultError>>,
}

struct Worker {
    sink: EventSink,
    vault: mpsc::WeakUnboundedSender<Command>,
    internal: mpsc::UnboundedSender<Internal>,
    live: Option<Live>,
    uploads: VecDeque<UploadRecord>,
    jobs: Vec<Job>,
    /// Work with no transfer to show for it, stopped with the session.
    tasks: Vec<AbortHandle>,
    /// Decrypted copies that would not go, tried again until they do.
    unwiped: Vec<PathBuf>,
    queued_downloads: VecDeque<(Uuid, DownloadWork)>,
    imports: VecDeque<ImportRecord>,
    /// Decoded messages, replaced when the session ends.
    transcripts: Transcripts,
    thumbnailer: Option<Thumbnailer>,
}

pub(crate) async fn run(
    sink: EventSink,
    vault: mpsc::WeakUnboundedSender<Command>,
    mut commands: mpsc::UnboundedReceiver<TransferCommand>,
    unwiped: Vec<PathBuf>,
) {
    let (internal, mut inbox) = mpsc::unbounded_channel();
    let mut worker = Worker::new(sink, vault, internal, unwiped);
    let mut next_wipe = tokio::time::Instant::now() + WIPE_EVERY;
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(command) => worker.command(command),
                None => break,
            },
            Some(message) = inbox.recv() => worker.message(message),
            () = tokio::time::sleep_until(next_wipe), if !worker.unwiped.is_empty() => {
                worker.unwiped.retain(|copy| !remove_copy(copy));
                next_wipe = tokio::time::Instant::now() + WIPE_EVERY;
            }
        }
    }
    worker.stop_all();
}

impl Worker {
    fn new(
        sink: EventSink,
        vault: mpsc::WeakUnboundedSender<Command>,
        internal: mpsc::UnboundedSender<Internal>,
        unwiped: Vec<PathBuf>,
    ) -> Self {
        Self {
            sink,
            vault,
            internal,
            live: None,
            uploads: VecDeque::new(),
            jobs: Vec::new(),
            tasks: Vec::new(),
            unwiped,
            queued_downloads: VecDeque::new(),
            imports: VecDeque::new(),
            transcripts: Transcripts::default(),
            thumbnailer: None,
        }
    }

    fn emit(&self, info: &TransferInfo) {
        (self.sink)(VaultEvent::Transfer(info.clone()));
    }

    fn command(&mut self, command: TransferCommand) {
        match command {
            TransferCommand::Session {
                state,
                account_dir,
                sealer,
                pinned,
            } => {
                // A refreshed session token arrives as a new state for the same
                // account, and must not end a transfer that is running.
                if let Some(live) = self.live.as_mut() {
                    if live.account_dir == account_dir {
                        live.state = *state;
                        live.pinned = pinned;
                        live.sealer = sealer;
                        return;
                    }
                }
                self.stop_all();
                self.unwiped.extend(wipe(&account_dir.join(OPEN_DIR)));
                self.live = Some(Live {
                    state: *state,
                    pinned,
                    account_dir,
                    sealer,
                });
                self.resume_saved();
            }
            TransferCommand::End => self.stop_all(),
            TransferCommand::Trust { pinned } => {
                if let Some(live) = self.live.as_mut() {
                    live.pinned = pinned;
                }
            }
            TransferCommand::Upload { request, reply } => {
                let _ = reply.send(self.enqueue(*request));
            }
            TransferCommand::Chat(command) => self.chat(command),
            TransferCommand::Retry { id } => self.retry(id),
            TransferCommand::Cancel { id } => self.cancel(id),
            TransferCommand::CancelUploads => self.cancel_uploads(),
            TransferCommand::Download {
                id,
                name,
                reference,
                target,
                reply,
            } => {
                if self.live.is_none() {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                }
                let info = TransferInfo {
                    id,
                    direction: Direction::Download,
                    name: name.clone(),
                    bytes_total: reference.byte_size,
                    chunks_done: 0,
                    chunks_total: reference.chunk_count,
                    state: TransferState::Queued,
                };
                self.emit(&info);
                self.jobs.push(Job {
                    info,
                    abort: None,
                    last_emit: Instant::now(),
                });
                self.queued_downloads.push_back((
                    id,
                    DownloadWork {
                        reference: *reference,
                        name,
                        target,
                        reply,
                    },
                ));
                self.start_next();
            }
            TransferCommand::Preview {
                reference,
                max,
                reply,
            } => {
                let Some(live) = &self.live else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                };
                let (state, pinned) = (live.state.clone(), live.pinned.clone());
                let cache = chunk_cache(live);
                self.spawn(async move {
                    let result = preview(state, pinned, cache, &reference, max).await;
                    let _ = reply.send(result);
                });
            }
            TransferCommand::Held { reply } => {
                let Some(live) = &self.live else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                };
                let cache = chunk_cache(live);
                self.spawn(async move {
                    let result = tokio::task::spawn_blocking(move || cache.held())
                        .await
                        .map_err(|_| VaultError::Gone);
                    let _ = reply.send(result);
                });
            }
            TransferCommand::Usage { reply } => {
                let Some(live) = &self.live else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                };
                let (state, pinned) = (live.state.clone(), live.pinned.clone());
                self.spawn(async move {
                    let result = async {
                        Ok(build_client(state, pinned)
                            .await?
                            .attachment_usage()
                            .await?)
                    }
                    .await;
                    let _ = reply.send(result);
                });
            }
        }
    }

    /// Runs `work` until it ends or the session does.
    fn spawn(&mut self, work: impl Future<Output = ()> + 'static) {
        self.tasks.retain(|task| !task.is_finished());
        self.tasks
            .push(tokio::task::spawn_local(work).abort_handle());
    }

    /// Runs a transfer and reports how it ended.
    fn spawn_transfer(
        &self,
        id: Uuid,
        work: impl Future<Output = Result<TransferState, VaultError>> + 'static,
    ) -> AbortHandle {
        let internal = self.internal.clone();
        tokio::task::spawn_local(async move {
            let report = ReportPanic { id, internal };
            let result = work.await;
            let _ = report.internal.send(Internal::Finished { id, result });
        })
        .abort_handle()
    }

    fn reader(&self) -> Option<Reader> {
        let live = self.live.as_ref()?;
        Some(Reader {
            state: live.state.clone(),
            pinned: live.pinned.clone(),
            cache: chunk_cache(live),
            held: self.transcripts.clone(),
        })
    }

    fn chat(&mut self, command: ChatCommand) {
        if let ChatCommand::Thumbnailer(thumbnailer) = command {
            self.thumbnailer = Some(thumbnailer);
            return;
        }
        let Some(reader) = self.reader() else {
            command.fail(VaultError::NotUnlocked);
            return;
        };
        let vault = self.vault.clone();
        match command {
            ChatCommand::Thumbnailer(_) => {}
            ChatCommand::Import { request, reply } => {
                let _ = reply.send(self.enqueue_import(*request));
            }
            ChatCommand::Transcript { entry, reply } => {
                self.spawn(async move {
                    let _ = reply.send(reader.transcript(&entry).await);
                });
            }
            ChatCommand::Search {
                query,
                conversation,
                mut reply,
            } => {
                self.spawn(async move {
                    let search = async {
                        let model = current_model(&vault).await?;
                        Ok(read::search(&reader, &model, &query, conversation.as_deref()).await)
                    };
                    let result = tokio::select! {
                        biased;
                        () = reply.closed() => return,
                        result = search => result,
                    };
                    let _ = reply.send(result);
                });
            }
            ChatCommand::Prefetch { reply } => {
                self.spawn(async move {
                    let result = async {
                        let model = current_model(&vault).await?;
                        read::prefetch(&reader, &model).await
                    }
                    .await;
                    let _ = reply.send(result);
                });
            }
            ChatCommand::DeleteMessages {
                conversation,
                messages,
                reply,
            } => {
                let importing = self
                    .imports
                    .iter()
                    .flat_map(|record| &record.request.chats)
                    .filter_map(|chat| chat.into.clone())
                    .collect();
                self.spawn(async move {
                    let result =
                        delete::run(&reader, &vault, &conversation, &messages, &importing).await;
                    let _ = reply.send(result);
                });
            }
            ChatCommand::Export {
                conversation,
                dir,
                format,
                reply,
            } => {
                let Some(account_dir) = self.live.as_ref().map(|live| live.account_dir.clone())
                else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                };
                self.spawn(async move {
                    let result = async {
                        let model = current_model(&vault).await?;
                        read::export(&reader, &model, &conversation, &dir, &account_dir, format)
                            .await
                    }
                    .await;
                    let _ = reply.send(result);
                });
            }
        }
    }

    fn enqueue_import(&mut self, request: crate::chats::ImportRequest) -> Result<Uuid, VaultError> {
        let record = ImportRecord::new(request)?;
        let id = record.id;
        self.track_import(&record);
        self.imports.push_back(record);
        self.save_imports();
        self.start_next();
        Ok(id)
    }

    fn track_import(&mut self, record: &ImportRecord) {
        let info = TransferInfo {
            id: record.id,
            direction: Direction::Import,
            name: record.name.clone(),
            bytes_total: record.size,
            chunks_done: 0,
            chunks_total: 0,
            state: TransferState::Queued,
        };
        self.emit(&info);
        self.jobs.push(Job {
            info,
            abort: None,
            last_emit: Instant::now(),
        });
    }

    fn start_import(&mut self, record: ImportRecord) {
        let (Some(live), Some(reader)) = (&self.live, self.reader()) else {
            return;
        };
        let context = import::Context {
            state: live.state.clone(),
            pinned: live.pinned.clone(),
            vault: self.vault.clone(),
            internal: self.internal.clone(),
            reader,
            thumbnailer: self.thumbnailer.clone(),
        };
        let id = record.id;
        let abort = self.spawn_transfer(id, import::run(context, record));
        if let Some(job) = self.jobs.iter_mut().find(|job| job.info.id == id) {
            job.abort = Some(abort);
            job.info.state = TransferState::Running;
            let info = job.info.clone();
            self.emit(&info);
        }
    }

    /// Takes back what a cancelled import left: its unfinished parts and the
    /// uploads it had open.
    fn abandon_import(&self, record: ImportRecord) {
        let Some(live) = &self.live else { return };
        let (state, pinned) = (live.state.clone(), live.pinned.clone());
        let vault = self.vault.clone();
        tokio::task::spawn_local(async move {
            // The daily trash sweep finds any parts this misses.
            let _ = import::abandon(&vault, &record).await;
            if record.reserved.is_empty() {
                return;
            }
            let Ok(client) = build_client(state, pinned).await else {
                return;
            };
            for id in record.reserved {
                let _ = client.release_attachment(id).await;
            }
        });
    }

    fn save_imports(&self) {
        let Some(live) = &self.live else { return };
        let records: Vec<&ImportRecord> = self.imports.iter().collect();
        save_records(live, IMPORT_RECORD, &records);
    }

    fn message(&mut self, message: Internal) {
        match message {
            Internal::Reserved {
                id,
                attachment,
                held,
            } => {
                if let Some(record) = self.imports.iter_mut().find(|record| record.id == id) {
                    record.reserved.retain(|other| *other != attachment);
                    if held {
                        record.reserved.push(attachment);
                    }
                    self.save_imports();
                }
            }
            Internal::Inline { id, name, media } => {
                if let Some(record) = self.imports.iter_mut().find(|record| record.id == id) {
                    record.inline.insert(name, *media);
                    self.save_imports();
                }
            }
            Internal::Progress { id, done, total } => {
                let Some(job) = self.jobs.iter_mut().find(|job| job.info.id == id) else {
                    return;
                };
                job.info.chunks_done = done;
                job.info.chunks_total = total;
                if job.info.state == TransferState::Queued {
                    job.info.state = TransferState::Running;
                }
                if job.last_emit.elapsed() >= PROGRESS_EVERY || done == total {
                    job.last_emit = Instant::now();
                    let info = job.info.clone();
                    self.emit(&info);
                }
            }
            Internal::Stored { id, blobs } => {
                if let Some(record) = self.uploads.iter_mut().find(|record| record.id == id) {
                    record.stored = Some(blobs);
                    self.save_queue();
                }
            }
            Internal::Finished { id, result } => {
                let Some(at) = self.jobs.iter().position(|job| job.info.id == id) else {
                    return;
                };
                let direction = self.jobs[at].info.direction;
                match result {
                    Ok(state) => {
                        let mut info = self.jobs.remove(at).info;
                        info.state = state;
                        info.chunks_done = info.chunks_total;
                        match direction {
                            Direction::Upload => {
                                self.uploads.retain(|record| record.id != id);
                                self.save_queue();
                            }
                            Direction::Import => {
                                self.imports.retain(|record| record.id != id);
                                self.save_imports();
                            }
                            Direction::Download => {}
                        }
                        self.emit(&info);
                    }
                    Err(error) => {
                        let job = &mut self.jobs[at];
                        job.abort = None;
                        job.info.state = TransferState::Failed(error.to_string());
                        let info = job.info.clone();
                        if direction == Direction::Download {
                            self.jobs.remove(at);
                        }
                        self.emit(&info);
                    }
                }
                self.start_next();
            }
        }
    }

    fn running(&self, direction: Direction) -> bool {
        self.jobs
            .iter()
            .any(|job| job.info.direction == direction && job.abort.is_some())
    }

    /// The first waiting upload that can run beside those running now.
    fn next_upload(&self) -> Option<&UploadRecord> {
        let running: Vec<&UploadRecord> = self
            .jobs
            .iter()
            .filter(|job| job.abort.is_some())
            .filter_map(|job| self.uploads.iter().find(|record| record.id == job.info.id))
            .collect();
        if running.len() >= UPLOADS_AT_ONCE {
            return None;
        }
        let large = |record: &UploadRecord| record.plan.chunk_count > 1;
        self.uploads.iter().find(|record| {
            let held_up = running.iter().any(|other| {
                // Two copies of a file sent together would both be stored, as
                // neither would find the other in the drive.
                let alike =
                    other.folder_id == record.folder_id && other.name.trim() == record.name.trim();
                alike || (large(other) && large(record))
            });
            !held_up
                && self.jobs.iter().any(|job| {
                    job.info.id == record.id
                        && job.abort.is_none()
                        && job.info.state == TransferState::Queued
                })
        })
    }

    /// Starts as many waiting uploads as can run together, and the next waiting
    /// import and download, one of each at a time.
    fn start_next(&mut self) {
        while let Some(record) = self.next_upload().cloned() {
            let id = record.id;
            self.start_upload(record);
            // Without a session nothing starts, and it would be found again.
            if !self
                .jobs
                .iter()
                .any(|job| job.info.id == id && job.abort.is_some())
            {
                break;
            }
        }
        if !self.running(Direction::Import) {
            let next = self.imports.iter().find(|record| {
                self.jobs.iter().any(|job| {
                    job.info.id == record.id
                        && job.abort.is_none()
                        && job.info.state == TransferState::Queued
                })
            });
            if let Some(record) = next.cloned() {
                self.start_import(record);
            }
        }
        if !self.running(Direction::Download) {
            if let Some((id, work)) = self.queued_downloads.pop_front() {
                self.start_download(id, work);
            }
        }
    }

    fn start_upload(&mut self, record: UploadRecord) {
        let Some(live) = &self.live else { return };
        let (state, pinned) = (live.state.clone(), live.pinned.clone());
        let (vault, internal, id) = (self.vault.clone(), self.internal.clone(), record.id);
        let abort = self.spawn_transfer(id, async move {
            upload(state, pinned, record, &vault, &internal).await
        });
        if let Some(job) = self.jobs.iter_mut().find(|job| job.info.id == id) {
            job.abort = Some(abort);
            job.info.state = TransferState::Running;
            let info = job.info.clone();
            self.emit(&info);
        }
    }

    fn start_download(&mut self, id: Uuid, work: DownloadWork) {
        let Some(live) = &self.live else {
            let _ = work.reply.send(Err(VaultError::NotUnlocked));
            return;
        };
        let (state, pinned) = (live.state.clone(), live.pinned.clone());
        let cache = chunk_cache(live);
        let account_dir = live.account_dir.clone();
        let internal = self.internal.clone();
        let DownloadWork {
            reference,
            name,
            target,
            reply,
        } = work;
        let abort = self.spawn_transfer(id, async move {
            let result = download(
                state,
                pinned,
                cache,
                account_dir,
                id,
                &reference,
                &name,
                target,
                &internal,
            )
            .await;
            match result {
                Ok(path) => {
                    let _ = reply.send(Ok(path));
                    Ok(TransferState::Done)
                }
                Err(error) => {
                    let message = error.to_string();
                    let _ = reply.send(Err(error));
                    Err(VaultError::File(message))
                }
            }
        });
        if let Some(job) = self.jobs.iter_mut().find(|job| job.info.id == id) {
            job.abort = Some(abort);
            job.info.state = TransferState::Running;
            let info = job.info.clone();
            self.emit(&info);
        }
    }

    fn enqueue(&mut self, request: DriveUpload) -> Result<Uuid, VaultError> {
        if self.live.is_none() {
            return Err(VaultError::NotUnlocked);
        }
        let meta = fs::metadata(&request.path)
            .map_err(|error| VaultError::File(format!("the file cannot be read: {error}")))?;
        if !meta.is_file() {
            return Err(VaultError::File("that is not a regular file".into()));
        }
        let plan = sealbook_core::file_attachment_plan(meta.len())?;
        let name = request
            .name
            .filter(|name| !name.trim().is_empty())
            .or_else(|| {
                request
                    .path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "file".into());
        let record = UploadRecord {
            id: Uuid::new_v4(),
            file_id: Uuid::new_v4().to_string(),
            path: request.path,
            folder_id: request.folder_id,
            name,
            mime_type: request.mime_type,
            size: meta.len(),
            modified: modified_of(&meta),
            plan,
            preview: request.preview.map(|preview| PreviewRecord {
                bytes_b64: URL_SAFE_NO_PAD.encode(preview.bytes),
                mime_type: preview.mime_type,
                width: preview.width,
                height: preview.height,
            }),
            stored: None,
        };
        let id = record.id;
        self.track(&record, TransferState::Queued);
        self.uploads.push_back(record);
        self.save_queue();
        self.start_next();
        Ok(id)
    }

    fn track(&mut self, record: &UploadRecord, state: TransferState) {
        let info = TransferInfo {
            id: record.id,
            direction: Direction::Upload,
            name: record.name.clone(),
            bytes_total: record.size,
            chunks_done: 0,
            chunks_total: record.plan.chunk_count,
            state,
        };
        self.emit(&info);
        self.jobs.push(Job {
            info,
            abort: None,
            last_emit: Instant::now(),
        });
    }

    fn retry(&mut self, id: Uuid) {
        if let Some(job) = self
            .jobs
            .iter_mut()
            .find(|job| job.info.id == id && matches!(job.info.state, TransferState::Failed(_)))
        {
            job.info.state = TransferState::Queued;
            let info = job.info.clone();
            self.emit(&info);
            self.start_next();
        }
    }

    fn cancel(&mut self, id: Uuid) {
        self.queued_downloads.retain(|(queued, _)| *queued != id);
        let Some(at) = self.jobs.iter().position(|job| job.info.id == id) else {
            return;
        };
        let job = self.jobs.remove(at);
        if let Some(abort) = &job.abort {
            abort.abort();
        }
        let mut info = job.info;
        info.state = TransferState::Cancelled;
        if let Some(at) = self.uploads.iter().position(|record| record.id == id) {
            let record = self.uploads.remove(at).expect("just found");
            self.save_queue();
            self.release_reservations(vec![record]);
        }
        if let Some(at) = self.imports.iter().position(|record| record.id == id) {
            let record = self.imports.remove(at).expect("just found");
            self.save_imports();
            self.abandon_import(record);
        }
        self.emit(&info);
        self.start_next();
    }

    /// Cancelling one at a time would start the next upload after each, and
    /// rewrite the saved queue and ask the server once per file.
    fn cancel_uploads(&mut self) {
        let records: Vec<UploadRecord> = self.uploads.drain(..).collect();
        self.save_queue();
        let (uploads, others): (Vec<Job>, Vec<Job>) = std::mem::take(&mut self.jobs)
            .into_iter()
            .partition(|job| job.info.direction == Direction::Upload);
        self.jobs = others;
        for job in uploads {
            if let Some(abort) = &job.abort {
                abort.abort();
            }
            let mut info = job.info;
            info.state = TransferState::Cancelled;
            self.emit(&info);
        }
        self.release_reservations(records);
    }

    /// Frees what cancelled uploads hold at the server. Best effort: the
    /// orphan sweep finds anything this misses.
    fn release_reservations(&self, records: Vec<UploadRecord>) {
        if records.is_empty() {
            return;
        }
        let Some(live) = &self.live else { return };
        let (state, pinned) = (live.state.clone(), live.pinned.clone());
        tokio::task::spawn_local(async move {
            let Ok(client) = build_client(state, pinned).await else {
                return;
            };
            // Most of a long queue never reached the server, and each delete
            // counts against the rate limit, so only what it holds is deleted.
            let Ok(rows) = client.list_attachments().await else {
                return;
            };
            let held: HashSet<Uuid> = rows.iter().map(|row| row.attachment_id).collect();
            for record in records {
                let mut ids = vec![record.plan.attachment_id];
                if let Some(stored) = record.stored {
                    ids = vec![stored.file.attachment_id];
                    ids.extend(stored.preview.map(|preview| preview.attachment_id));
                }
                for id in ids.into_iter().filter(|id| held.contains(id)) {
                    let _ = client.release_attachment(id).await;
                }
            }
        });
    }

    fn resume_saved(&mut self) {
        let Some(live) = &self.live else { return };
        let saved: Vec<UploadRecord> = load_records(live, QUEUE_RECORD);
        let imports: Vec<ImportRecord> = load_records(live, IMPORT_RECORD);
        for record in saved {
            self.track(&record, TransferState::Queued);
            self.uploads.push_back(record);
        }
        for record in imports {
            self.track_import(&record);
            self.imports.push_back(record);
        }
        self.start_next();
    }

    fn save_queue(&self) {
        let Some(live) = &self.live else { return };
        let records: Vec<&UploadRecord> = self.uploads.iter().collect();
        save_records(live, QUEUE_RECORD, &records);
    }

    /// Stops every task and forgets this session's in-memory state. The saved
    /// queue stays on disk for the next unlock, and the open folder goes.
    fn stop_all(&mut self) {
        for job in self.jobs.drain(..) {
            if let Some(abort) = job.abort {
                abort.abort();
            }
        }
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.uploads.clear();
        self.imports.clear();
        self.queued_downloads.clear();
        // A new one, so a read still finishing cannot fill the next session's.
        self.transcripts = Transcripts::default();
        if let Some(live) = self.live.take() {
            self.unwiped.extend(wipe(&live.account_dir.join(OPEN_DIR)));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn save_records<T: Serialize>(live: &Live, name: &str, records: &[&T]) {
    let path = live.account_dir.join(name);
    if records.is_empty() {
        let _ = fs::remove_file(path);
        return;
    }
    let Ok(json) = serde_json::to_vec(records) else {
        return;
    };
    if let Ok(sealed) = live.sealer.seal(name, &json) {
        let _ = write_private(&path, &sealed);
    }
}

fn load_records<T: serde::de::DeserializeOwned>(live: &Live, name: &str) -> Vec<T> {
    let path = live.account_dir.join(name);
    let Ok(sealed) = fs::read(&path) else {
        return Vec::new();
    };
    // Sealed under the account's key: a record that no longer opens (a password
    // change since) is a lost queue, and the reservations expire on their own.
    match live
        .sealer
        .open(name, &sealed)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok())
    {
        Some(records) => records,
        None => {
            let _ = fs::remove_file(path);
            Vec::new()
        }
    }
}

fn chunk_cache(live: &Live) -> ChunkCache {
    ChunkCache {
        dir: live.account_dir.join(CACHE_DIR),
        budget: CACHE_BUDGET,
    }
}

/// Clears up what a run that crashed could not, for every account under `root`:
/// the decrypted copies, and what it was still writing elsewhere. Answers with the
/// copies that would not go.
pub(crate) fn clear_leftovers(root: &Path) -> Vec<PathBuf> {
    let mut left = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return left;
    };
    for entry in entries.flatten() {
        let is_account = entry
            .file_name()
            .to_str()
            .is_some_and(|name| Uuid::parse_str(name).is_ok());
        if is_account && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            left.extend(wipe(&entry.path().join(OPEN_DIR)));
            unfinished::clear(&entry.path());
        }
    }
    left
}

/// Removes every copy in an open folder that can be, and answers with the rest.
/// Windows keeps a file that another program has open. The rest are named one
/// by one, since the next unlock puts new copies in the same folder.
fn wipe(open_dir: &Path) -> Vec<PathBuf> {
    let Ok(copies) = fs::read_dir(open_dir) else {
        return Vec::new();
    };
    let left: Vec<PathBuf> = copies
        .flatten()
        .map(|copy| copy.path())
        .filter(|copy| !remove_copy(copy))
        .collect();
    let _ = fs::remove_dir(open_dir);
    left
}

/// Removes one copy with the folder it is in, or as much of it as will go.
fn remove_copy(copy: &Path) -> bool {
    if let Ok(files) = fs::read_dir(copy) {
        for file in files.flatten() {
            let _ = fs::remove_file(file.path());
        }
    }
    let removed = if copy.is_dir() {
        fs::remove_dir_all(copy)
    } else {
        fs::remove_file(copy)
    };
    match removed {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

pub(crate) fn modified_of(meta: &fs::Metadata) -> (u64, u32) {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or((0, 0), |since| (since.as_secs(), since.subsec_nanos()))
}

/// The date of the record's file as payloads hold one. A disk that keeps no
/// dates gives the epoch, which is not one.
fn modified_stamp(record: &UploadRecord) -> Option<String> {
    let seconds = i64::try_from(record.modified.0).ok().filter(|at| *at > 0)?;
    Some(jiff::Timestamp::from_second(seconds).ok()?.to_string())
}

pub(crate) async fn build_client(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
) -> Result<SealbookClient, VaultError> {
    let mut client = SealbookClient::with_state_and_tls(state, pinned)?;
    client.refresh_collection_key().await?;
    Ok(client)
}

/// A client that only reads files. Each is opened with a key of its own, so
/// nothing is asked of the server until a chunk is not in the cache.
pub(crate) fn reading_client(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
) -> Result<SealbookClient, VaultError> {
    Ok(SealbookClient::with_state_and_tls(state, pinned)?)
}

/// A file read a range at a time, off the vault's thread.
pub(crate) struct FileSource {
    file: Arc<fs::File>,
}

impl FileSource {
    pub(crate) fn open(path: &Path) -> Result<Self, VaultError> {
        let file = fs::File::open(path)
            .map_err(|error| VaultError::File(format!("the file cannot be read: {error}")))?;
        Ok(Self {
            file: Arc::new(file),
        })
    }
}

impl ChunkSource for FileSource {
    async fn read(&mut self, start: u64, end: u64) -> io::Result<Vec<u8>> {
        let file = self.file.clone();
        let len = usize::try_from(end - start).map_err(io::Error::other)?;
        tokio::task::spawn_blocking(move || {
            let mut buffer = vec![0; len];
            read_exact_at(&file, &mut buffer, start)?;
            Ok(buffer)
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[cfg(unix)]
fn read_exact_at(file: &fs::File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &fs::File, mut buffer: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buffer.is_empty() {
        let read = file.seek_read(buffer, offset)?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer = &mut buffer[read..];
        offset += read as u64;
    }
    Ok(())
}

fn unchanged(record: &UploadRecord) -> Result<(), VaultError> {
    let changed = || VaultError::File("the file changed after it was queued".into());
    let meta = fs::metadata(&record.path)
        .map_err(|error| VaultError::File(format!("the file cannot be read: {error}")))?;
    if meta.len() != record.size || modified_of(&meta) != record.modified {
        return Err(changed());
    }
    Ok(())
}

pub(crate) fn attachment_entry(
    uploaded: &UploadedAttachment,
    name: &str,
    mime_type: &str,
    dimensions: Option<(u32, u32)>,
) -> CoreNoteAttachment {
    CoreNoteAttachment {
        id: uploaded.attachment_id.to_string(),
        filename: name.to_string(),
        mime_type: mime_type.to_string(),
        byte_size: uploaded.byte_size,
        width: dimensions.map(|(width, _)| width),
        height: dimensions.map(|(_, height)| height),
        adk: uploaded.key_b64.clone(),
        content_hash: uploaded.content_hash_b64.clone(),
        chunk_size: uploaded.chunk_size,
        chunk_count: uploaded.chunk_count,
        extra: "{}".to_string(),
        ..Default::default()
    }
}

async fn upload(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    record: UploadRecord,
    vault: &mpsc::WeakUnboundedSender<Command>,
    internal: &mpsc::UnboundedSender<Internal>,
) -> Result<TransferState, VaultError> {
    let id = record.id;
    let stored = match record.stored.clone() {
        Some(stored) => stored,
        None => {
            unchanged(&record)?;
            if already_stored(vault, &record).await? {
                return Ok(TransferState::Skipped);
            }
            let mut client = build_client(state, pinned).await?;
            let file = fs::File::open(&record.path)
                .map_err(|error| VaultError::File(format!("the file cannot be read: {error}")))?;
            let mut source = FileSource {
                file: Arc::new(file),
            };
            let file = client
                .upload_file(&record.plan, &mut source, |progress| {
                    let _ = internal.send(Internal::Progress {
                        id,
                        done: progress.done,
                        total: progress.total,
                    });
                })
                .await?;
            // A file that changed while it was read has chunks from two versions.
            unchanged(&record)?;
            let preview = match &record.preview {
                Some(preview) => {
                    let bytes = URL_SAFE_NO_PAD
                        .decode(&preview.bytes_b64)
                        .map_err(|_| VaultError::File("the saved preview is damaged".into()))?;
                    Some(client.upload_attachment(&bytes).await?)
                }
                None => None,
            };
            let stored = StoredBlobs { file, preview };
            let _ = internal.send(Internal::Stored {
                id,
                blobs: stored.clone(),
            });
            stored
        }
    };

    let model = current_model(vault).await?;
    if model.get(&record.file_id).is_some() {
        // A write that landed before the record could be removed.
        return Ok(TransferState::Done);
    }
    let vault = vault.upgrade().ok_or(VaultError::Gone)?;

    let folder_id = model.drive_container(&record.folder_id);
    let preview = match (&record.preview, &stored.preview) {
        (Some(meta), Some(blob)) => Some(attachment_entry(
            blob,
            &record.name,
            &meta.mime_type,
            Some((meta.width, meta.height)),
        )),
        _ => None,
    };
    let draft = CoreDriveFileDraft {
        name: record.name.clone(),
        folder_id,
        file: Some(attachment_entry(
            &stored.file,
            &record.name,
            &record.mime_type,
            None,
        )),
        preview,
        modified_at: modified_stamp(&record),
        raw: None,
    };
    let file_id = record.file_id.clone();
    let (reply, written) = oneshot::channel();
    vault
        .send(Command::Edit {
            build: Box::new(move |context| {
                let write = context.editor.drive_file(&file_id, &draft)?;
                // Named here, as two uploads of one name can end side by side.
                Ok(keep_apart(context, vec![write])?.0)
            }),
            reply,
        })
        .map_err(|_| VaultError::Gone)?;
    written.await.map_err(|_| VaultError::Gone)??;
    Ok(TransferState::Done)
}

pub(crate) async fn current_model(
    vault: &mpsc::WeakUnboundedSender<Command>,
) -> Result<Arc<VaultModel>, VaultError> {
    let vault = vault.upgrade().ok_or(VaultError::Gone)?;
    let (reply, model) = oneshot::channel();
    vault
        .send(Command::Model { reply })
        .map_err(|_| VaultError::Gone)?;
    let model = model.await.map_err(|_| VaultError::Gone)?;
    model.ok_or(VaultError::NotUnlocked)
}

/// Whether the destination folder already has this file, by name and content. Its
/// copy has a number if the name was taken when it was stored.
/// The file is only read when a stored one has the same name and size.
async fn already_stored(
    vault: &mpsc::WeakUnboundedSender<Command>,
    record: &UploadRecord,
) -> Result<bool, VaultError> {
    let model = current_model(vault).await?;
    let folder = model.drive_container(&record.folder_id);
    // Stored names are trimmed when written.
    let name = record.name.trim();
    let alike: Vec<_> = model
        .drive_files()
        .filter(|file| {
            file.trashed_at.is_none()
                && (file.name == name || is_numbered_file_name(&file.name, name))
                && model.drive_container(&file.folder_id) == folder
        })
        .collect();
    if !alike.iter().any(|file| file.name == name) {
        return Ok(false);
    }
    let hashes: HashSet<&str> = alike
        .iter()
        .filter_map(|file| file.file.as_ref())
        .filter(|entry| {
            entry.byte_size == record.size && entry.chunk_size == record.plan.chunk_size
        })
        .map(|entry| entry.content_hash.as_str())
        .collect();
    if hashes.is_empty() {
        return Ok(false);
    }
    let hash = content_hash(record).await?;
    unchanged(record)?;
    Ok(hashes.contains(hash.as_str()))
}

/// The hash an upload of the record's file would store.
async fn content_hash(record: &UploadRecord) -> Result<String, VaultError> {
    let unreadable =
        |error: io::Error| VaultError::File(format!("the file cannot be read: {error}"));
    let mut source = FileSource {
        file: Arc::new(fs::File::open(&record.path).map_err(unreadable)?),
    };
    let mut digests = Vec::with_capacity(record.plan.chunk_count as usize);
    for range in sealbook_core::attachment_ranges(&record.plan) {
        let mut chunk = source
            .read(range.start, range.end)
            .await
            .map_err(unreadable)?;
        chunk.resize(range.len as usize, 0);
        digests.push(sealbook_core::attachment_chunk_digest(&chunk));
    }
    Ok(sealbook_core::attachment_content_hash(&digests)?)
}

/// How many chunks of each downloaded file this device holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldFiles(HashMap<Uuid, u32>);

impl HeldFiles {
    /// Whether all `chunk_count` chunks of the file are here, so opening it
    /// needs no server.
    pub fn whole(&self, id: Uuid, chunk_count: u32) -> bool {
        self.0.get(&id).is_some_and(|chunks| *chunks >= chunk_count)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromIterator<(Uuid, u32)> for HeldFiles {
    fn from_iter<T: IntoIterator<Item = (Uuid, u32)>>(chunks: T) -> Self {
        Self(chunks.into_iter().collect())
    }
}

/// Chunks kept as the server sent them: the nonce, a newline, then the
/// ciphertext. Anything unreadable is a miss.
#[derive(Clone)]
pub(crate) struct ChunkCache {
    dir: PathBuf,
    budget: u64,
}

impl ChunkCache {
    fn path(&self, id: Uuid, index: u32) -> PathBuf {
        self.dir.join(id.to_string()).join(index.to_string())
    }

    pub(crate) fn has(&self, id: Uuid, index: u32) -> bool {
        self.path(id, index).is_file()
    }

    pub(crate) fn get(&self, id: Uuid, index: u32) -> Option<SealedChunk> {
        let path = self.path(id, index);
        let bytes = fs::read(&path).ok()?;
        let split = bytes.iter().position(|byte| *byte == b'\n')?;
        let nonce = String::from_utf8(bytes[..split].to_vec()).ok()?;
        if let Ok(file) = fs::File::options().write(true).open(&path) {
            let _ = file.set_modified(SystemTime::now());
        }
        Some(SealedChunk {
            nonce,
            ciphertext: bytes[split + 1..].to_vec(),
        })
    }

    fn put(&self, id: Uuid, index: u32, chunk: &SealedChunk) {
        let dir = self.dir.join(id.to_string());
        if create_private_dir(&self.dir).is_err() || create_private_dir(&dir).is_err() {
            return;
        }
        let mut bytes = Vec::with_capacity(chunk.nonce.len() + 1 + chunk.ciphertext.len());
        bytes.extend_from_slice(chunk.nonce.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(&chunk.ciphertext);
        let path = self.path(id, index);
        let temp = dir.join(format!("{index}.tmp"));
        if write_private(&temp, &bytes).is_err() || fs::rename(&temp, &path).is_err() {
            let _ = fs::remove_file(&temp);
            return;
        }
        self.evict(&path);
    }

    fn remove(&self, id: Uuid, index: u32) {
        let _ = fs::remove_file(self.path(id, index));
    }

    pub(crate) fn remove_all(&self, id: Uuid) {
        let _ = fs::remove_dir_all(self.dir.join(id.to_string()));
    }

    fn held(&self) -> HeldFiles {
        let Ok(attachments) = fs::read_dir(&self.dir) else {
            return HeldFiles::default();
        };
        attachments
            .flatten()
            .filter_map(|attachment| {
                let id = attachment.file_name().to_str()?.parse().ok()?;
                // A chunk still being written has a name that is not a number.
                let chunks = fs::read_dir(attachment.path())
                    .ok()?
                    .flatten()
                    .filter(|chunk| {
                        let name = chunk.file_name();
                        name.to_str()
                            .is_some_and(|name| name.parse::<u32>().is_ok())
                    })
                    .count();
                (chunks > 0).then_some((id, chunks as u32))
            })
            .collect()
    }

    /// Drops the least recently used chunks until the cache fits its budget.
    fn evict(&self, keep: &Path) {
        let mut files = Vec::new();
        let Ok(attachments) = fs::read_dir(&self.dir) else {
            return;
        };
        for attachment in attachments.flatten() {
            let Ok(chunks) = fs::read_dir(attachment.path()) else {
                continue;
            };
            for chunk in chunks.flatten() {
                if let Ok(meta) = chunk.metadata() {
                    if let Ok(used) = meta.modified() {
                        files.push((used, meta.len(), chunk.path()));
                    }
                }
            }
        }
        let mut total: u64 = files.iter().map(|(_, len, _)| len).sum();
        files.sort_by_key(|(used, _, _)| *used);
        for (_, len, path) in files {
            if total <= self.budget {
                break;
            }
            if path != keep && fs::remove_file(&path).is_ok() {
                total -= len;
            }
        }
    }
}

/// One chunk of a file, padded, from the cache or the server. A cached chunk
/// that does not open is dropped and fetched again.
pub(crate) async fn chunk(
    client: &SealbookClient,
    cache: &ChunkCache,
    reference: &UploadedAttachment,
    index: u32,
) -> Result<Vec<u8>, VaultError> {
    if let Some(sealed) = cache.get(reference.attachment_id, index) {
        match client.open_sealed_chunk(reference, index, &sealed) {
            Ok(plaintext) => return Ok(plaintext),
            Err(_) => cache.remove(reference.attachment_id, index),
        }
    }
    let sealed = client.download_sealed_chunk(reference, index).await?;
    let plaintext = client.open_sealed_chunk(reference, index, &sealed)?;
    cache.put(reference.attachment_id, index, &sealed);
    Ok(plaintext)
}

async fn preview(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    cache: ChunkCache,
    reference: &UploadedAttachment,
    max: usize,
) -> Result<Vec<u8>, VaultError> {
    let client = reading_client(state, pinned)?;
    let mut bytes = Vec::new();
    for index in 0..reference.chunk_count {
        if bytes.len() >= max {
            break;
        }
        let plaintext = chunk(&client, &cache, reference, index).await?;
        bytes.extend_from_slice(file_part(reference, index, &plaintext));
    }
    bytes.truncate(max);
    Ok(bytes)
}

/// Where a file's bytes are written, and how.
pub(crate) struct Writing<'a> {
    pub path: &'a Path,
    pub modified_at: Option<&'a str>,
    /// Closed to other users.
    pub private: bool,
}

/// Fetches a file a chunk at a time, calling `progress` with how many are done,
/// and checks it against its hash. A failure leaves what it had written.
pub(crate) async fn write_file(
    client: &SealbookClient,
    cache: &ChunkCache,
    reference: &UploadedAttachment,
    writing: Writing<'_>,
    progress: impl Fn(u32),
) -> Result<(), VaultError> {
    let io = |error: io::Error| VaultError::File(error.to_string());
    let mut file = if writing.private {
        crate::store::create_private_file(writing.path)
    } else {
        fs::File::create(writing.path)
    }
    .map_err(io)?;
    // Before there is anything in it, so that not even part of one goes unmarked.
    quarantine(writing.path);
    let mut digests = Vec::with_capacity(reference.chunk_count as usize);
    let mut decrypted = 0u64;
    for index in 0..reference.chunk_count {
        let plaintext = chunk(client, cache, reference, index).await?;
        digests.push(sealbook_core::attachment_chunk_digest(&plaintext));
        decrypted += plaintext.len() as u64;
        file.write_all(file_part(reference, index, &plaintext))
            .map_err(io)?;
        progress(index + 1);
    }
    verify_download(reference, &digests, decrypted)?;
    if let Some(at) = writing
        .modified_at
        .and_then(|stamp| stamp.parse::<jiff::Timestamp>().ok())
        .and_then(|at| std::time::SystemTime::try_from(at).ok())
    {
        // Not every disk takes every date, and the file is whole without it.
        let _ = file.set_modified(at);
    }
    file.sync_all().map_err(io)
}

#[allow(clippy::too_many_arguments)]
async fn download(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    cache: ChunkCache,
    account_dir: PathBuf,
    id: Uuid,
    reference: &UploadedAttachment,
    name: &str,
    target: DownloadTarget,
    internal: &mpsc::UnboundedSender<Internal>,
) -> Result<PathBuf, VaultError> {
    let open_dir = account_dir.join(OPEN_DIR);
    let (dir, modified_at, private) = match target {
        DownloadTarget::Export { dir, modified_at } => (dir, modified_at, false),
        DownloadTarget::Open => (open_dir.join(Uuid::new_v4().to_string()), None, true),
    };
    let io = |error: io::Error| VaultError::File(error.to_string());
    if private {
        create_private_dir(&open_dir).map_err(io)?;
        // Before the copy is written. The file still opens on a volume that
        // cannot hold the mark.
        let _ = exclude_from_backups(&open_dir);
        create_private_dir(&dir).map_err(io)?;
    } else {
        fs::create_dir_all(&dir).map_err(io)?;
    }
    let client = reading_client(state, pinned)?;
    let unfinished = Unfinished::start(&dir, (!private).then_some(account_dir.as_path()))?;
    let writing = Writing {
        path: unfinished.path(),
        modified_at: modified_at.as_deref(),
        private,
    };
    write_file(&client, &cache, reference, writing, |done| {
        let _ = internal.send(Internal::Progress {
            id,
            done,
            total: reference.chunk_count,
        });
    })
    .await?;
    let destination = free_name(&dir, &safe_file_name(name));
    unfinished.finish(&destination).map_err(io)?;
    Ok(destination)
}

/// `name` in `dir`, or `name (2)`, `name (3)` and so on when taken, so a
/// download never replaces a file the person already has.
pub fn free_name(dir: &Path, name: &str) -> PathBuf {
    dir.join(free_file_name(name, |name| dir.join(name).exists()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_taken_name_gets_a_number_and_keeps_its_extension() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), b"1").unwrap();
        assert_eq!(free_name(dir.path(), "b.txt"), dir.path().join("b.txt"));
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (2).txt"));
        fs::write(dir.path().join("a (2).txt"), b"2").unwrap();
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (3).txt"));
    }

    fn worker() -> (Worker, mpsc::UnboundedReceiver<Internal>) {
        let (vault, _) = mpsc::unbounded_channel();
        let (internal, inbox) = mpsc::unbounded_channel();
        let worker = Worker::new(Arc::new(|_| {}), vault.downgrade(), internal, Vec::new());
        (worker, inbox)
    }

    fn queue_upload(worker: &mut Worker, name: &str) -> Uuid {
        let size = 9 * 1024 * 1024;
        let record = UploadRecord {
            id: Uuid::new_v4(),
            file_id: Uuid::new_v4().to_string(),
            path: PathBuf::from(name),
            folder_id: "folder".into(),
            name: name.into(),
            mime_type: "application/octet-stream".into(),
            size,
            modified: (0, 0),
            plan: sealbook_core::file_attachment_plan(size).unwrap(),
            preview: None,
            stored: None,
        };
        let id = record.id;
        worker.track(&record, TransferState::Queued);
        worker.uploads.push_back(record);
        id
    }

    #[tokio::test]
    async fn an_upload_holds_its_place_until_its_result_is_handled() {
        let (mut worker, _inbox) = worker();
        let first = queue_upload(&mut worker, "a.bin");
        let second = queue_upload(&mut worker, "b.bin");
        let task = tokio::spawn(async {});
        let abort = task.abort_handle();
        task.await.unwrap();
        worker.jobs[0].abort = Some(abort);
        worker.jobs[0].info.state = TransferState::Running;
        assert!(
            worker.next_upload().is_none(),
            "started beside an upload still shown as running"
        );

        worker.message(Internal::Finished {
            id: first,
            result: Ok(TransferState::Done),
        });
        assert_eq!(worker.next_upload().map(|record| record.id), Some(second));
    }

    #[tokio::test]
    async fn a_transfer_that_panics_is_reported_and_frees_its_place() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut worker, mut inbox) = worker();
                let first = queue_upload(&mut worker, "a.bin");
                let second = queue_upload(&mut worker, "b.bin");
                worker.jobs[0].abort =
                    Some(worker.spawn_transfer(first, async { panic!("a bug in a transfer") }));

                let message = inbox.recv().await.unwrap();
                worker.message(message);
                assert!(matches!(
                    worker.jobs[0].info.state,
                    TransferState::Failed(_)
                ));
                assert_eq!(worker.next_upload().map(|record| record.id), Some(second));
            })
            .await;
    }

    #[tokio::test]
    async fn a_cancelled_transfer_reports_nothing() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (worker, mut inbox) = worker();
                let abort = worker.spawn_transfer(Uuid::new_v4(), std::future::pending());
                tokio::task::yield_now().await;
                abort.abort();
                while !abort.is_finished() {
                    tokio::task::yield_now().await;
                }
                assert!(inbox.try_recv().is_err());
            })
            .await;
    }
}
