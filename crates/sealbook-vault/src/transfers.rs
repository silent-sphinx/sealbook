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
//! a file of the same name and content finishes as skipped.
//!
//! **Downloads are cached as the server holds them.** Each chunk is kept as the
//! nonce and ciphertext that arrived, and is opened with the file's key on every
//! read, so a tampered or stale cache file fails to open and is fetched again.
//! The cache is only ever a copy.

use std::collections::{HashSet, VecDeque};
use std::fs;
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
use sealbook_core::{AttachmentPlan, CoreDriveFileDraft, CoreNoteAttachment};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::model::VaultModel;
use crate::store::{create_private_dir, write_private, BlobSealer};
use crate::{Command, EventSink, VaultError, VaultEvent};

/// The default budget for downloaded chunks kept on this device.
pub const CACHE_BUDGET: u64 = 1024 * 1024 * 1024;

const QUEUE_RECORD: &str = "transfers.sbx";
const OPEN_DIR: &str = "open";
const CACHE_DIR: &str = "drive-cache";
const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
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
    Export { dir: PathBuf },
    /// A copy to open in another program: in a private folder that is wiped on
    /// lock, quit and start-up.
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
    Usage {
        reply: oneshot::Sender<Result<sealbook_protocol::AttachmentUsageResponse, VaultError>>,
    },
}

impl TransferCommand {
    pub(crate) fn fail(self, error: VaultError) {
        match self {
            Self::Upload { reply, .. } => drop(reply.send(Err(error))),
            Self::Download { reply, .. } => drop(reply.send(Err(error))),
            Self::Preview { reply, .. } => drop(reply.send(Err(error))),
            Self::Usage { reply } => drop(reply.send(Err(error))),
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
struct StoredBlobs {
    file: UploadedAttachment,
    preview: Option<UploadedAttachment>,
}

enum Internal {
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
    abort: Option<AbortHandle>,
    last_emit: Instant,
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
    queued_downloads: VecDeque<(Uuid, DownloadWork)>,
}

pub(crate) async fn run(
    sink: EventSink,
    vault: mpsc::WeakUnboundedSender<Command>,
    mut commands: mpsc::UnboundedReceiver<TransferCommand>,
) {
    let (internal, mut inbox) = mpsc::unbounded_channel();
    let mut worker = Worker {
        sink,
        vault,
        internal,
        live: None,
        uploads: VecDeque::new(),
        jobs: Vec::new(),
        queued_downloads: VecDeque::new(),
    };
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(command) => worker.command(command),
                None => break,
            },
            Some(message) = inbox.recv() => worker.message(message),
        }
    }
    worker.stop_all();
}

impl Worker {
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
                wipe(&account_dir.join(OPEN_DIR));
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
            TransferCommand::Retry { id } => self.retry(id),
            TransferCommand::Cancel { id } => self.cancel(id),
            TransferCommand::CancelUploads => self.cancel_uploads(),
            TransferCommand::Download {
                name,
                reference,
                target,
                reply,
            } => {
                if self.live.is_none() {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                }
                let id = Uuid::new_v4();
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
                tokio::task::spawn_local(async move {
                    let result = preview(state, pinned, cache, &reference, max).await;
                    let _ = reply.send(result);
                });
            }
            TransferCommand::Usage { reply } => {
                let Some(live) = &self.live else {
                    let _ = reply.send(Err(VaultError::NotUnlocked));
                    return;
                };
                let (state, pinned) = (live.state.clone(), live.pinned.clone());
                tokio::task::spawn_local(async move {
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

    fn message(&mut self, message: Internal) {
        match message {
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
                let is_upload = self.jobs[at].info.direction == Direction::Upload;
                match result {
                    Ok(state) => {
                        let mut info = self.jobs.remove(at).info;
                        info.state = state;
                        info.chunks_done = info.chunks_total;
                        if is_upload {
                            self.uploads.retain(|record| record.id != id);
                            self.save_queue();
                        }
                        self.emit(&info);
                    }
                    Err(error) => {
                        let job = &mut self.jobs[at];
                        job.abort = None;
                        job.info.state = TransferState::Failed(error.to_string());
                        let info = job.info.clone();
                        if !is_upload {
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
        self.jobs.iter().any(|job| {
            job.info.direction == direction
                && job.abort.as_ref().is_some_and(|abort| !abort.is_finished())
        })
    }

    /// Starts the next waiting upload and the next waiting download, one of each
    /// at a time.
    fn start_next(&mut self) {
        if !self.running(Direction::Upload) {
            let next = self.uploads.iter().find(|record| {
                self.jobs.iter().any(|job| {
                    job.info.id == record.id
                        && job.abort.is_none()
                        && job.info.state == TransferState::Queued
                })
            });
            if let Some(record) = next.cloned() {
                self.start_upload(record);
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
        let handle = tokio::task::spawn_local(async move {
            let result = upload(state, pinned, record, &vault, &internal).await;
            let _ = internal.send(Internal::Finished { id, result });
        });
        if let Some(job) = self.jobs.iter_mut().find(|job| job.info.id == id) {
            job.abort = Some(handle.abort_handle());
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
        let open_dir = live.account_dir.join(OPEN_DIR);
        let internal = self.internal.clone();
        let DownloadWork {
            reference,
            name,
            target,
            reply,
        } = work;
        let handle = tokio::task::spawn_local(async move {
            let result = download(
                state, pinned, cache, open_dir, id, &reference, &name, target, &internal,
            )
            .await;
            let outcome = match result {
                Ok(path) => {
                    let _ = reply.send(Ok(path));
                    Ok(TransferState::Done)
                }
                Err(error) => {
                    let message = error.to_string();
                    let _ = reply.send(Err(error));
                    Err(VaultError::File(message))
                }
            };
            let _ = internal.send(Internal::Finished {
                id,
                result: outcome,
            });
        });
        if let Some(job) = self.jobs.iter_mut().find(|job| job.info.id == id) {
            job.abort = Some(handle.abort_handle());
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
        let saved = load_queue(live);
        for record in saved {
            self.track(&record, TransferState::Queued);
            self.uploads.push_back(record);
        }
        self.start_next();
    }

    fn save_queue(&self) {
        let Some(live) = &self.live else { return };
        let path = live.account_dir.join(QUEUE_RECORD);
        if self.uploads.is_empty() {
            let _ = fs::remove_file(path);
            return;
        }
        let records: Vec<&UploadRecord> = self.uploads.iter().collect();
        let Ok(json) = serde_json::to_vec(&records) else {
            return;
        };
        if let Ok(sealed) = live.sealer.seal(QUEUE_RECORD, &json) {
            let _ = write_private(&path, &sealed);
        }
    }

    /// Stops every task and forgets this session's in-memory state. The saved
    /// queue stays on disk for the next unlock, and the open folder goes.
    fn stop_all(&mut self) {
        for job in self.jobs.drain(..) {
            if let Some(abort) = job.abort {
                abort.abort();
            }
        }
        self.uploads.clear();
        self.queued_downloads.clear();
        if let Some(live) = self.live.take() {
            wipe(&live.account_dir.join(OPEN_DIR));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn load_queue(live: &Live) -> Vec<UploadRecord> {
    let path = live.account_dir.join(QUEUE_RECORD);
    let Ok(sealed) = fs::read(&path) else {
        return Vec::new();
    };
    // Sealed under the account's key: a record that no longer opens (a password
    // change since) is a lost queue, and the reservations expire on their own.
    match live
        .sealer
        .open(QUEUE_RECORD, &sealed)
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

fn wipe(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

fn modified_of(meta: &fs::Metadata) -> (u64, u32) {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or((0, 0), |since| (since.as_secs(), since.subsec_nanos()))
}

async fn build_client(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
) -> Result<SealbookClient, VaultError> {
    let mut client = SealbookClient::with_state_and_tls(state, pinned)?;
    client.refresh_collection_key().await?;
    Ok(client)
}

/// A file read a range at a time, off the vault's thread.
struct FileSource {
    file: Arc<fs::File>,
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

fn attachment_entry(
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
        raw: None,
    };
    let file_id = record.file_id.clone();
    let (reply, written) = oneshot::channel();
    vault
        .send(Command::Edit {
            build: Box::new(move |context| {
                Ok(vec![context.editor.drive_file(&file_id, &draft)?])
            }),
            reply,
        })
        .map_err(|_| VaultError::Gone)?;
    written.await.map_err(|_| VaultError::Gone)??;
    Ok(TransferState::Done)
}

async fn current_model(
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

/// Whether the destination folder already has this file, by name and content.
/// The file is only read when a stored one has the same name and size.
async fn already_stored(
    vault: &mpsc::WeakUnboundedSender<Command>,
    record: &UploadRecord,
) -> Result<bool, VaultError> {
    let model = current_model(vault).await?;
    let folder = model.drive_container(&record.folder_id);
    // Stored names are trimmed when written.
    let name = record.name.trim();
    let hashes: HashSet<&str> = model
        .drive_files()
        .filter(|file| {
            file.trashed_at.is_none()
                && file.name == name
                && model.drive_container(&file.folder_id) == folder
        })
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

/// Chunks kept as the server sent them: the nonce, a newline, then the
/// ciphertext. Anything unreadable is a miss.
struct ChunkCache {
    dir: PathBuf,
    budget: u64,
}

impl ChunkCache {
    fn path(&self, id: Uuid, index: u32) -> PathBuf {
        self.dir.join(id.to_string()).join(index.to_string())
    }

    fn get(&self, id: Uuid, index: u32) -> Option<SealedChunk> {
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
async fn chunk(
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
    let client = build_client(state, pinned).await?;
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

#[allow(clippy::too_many_arguments)]
async fn download(
    state: LocalState,
    pinned: Option<rustls_pki_types::CertificateDer<'static>>,
    cache: ChunkCache,
    open_dir: PathBuf,
    id: Uuid,
    reference: &UploadedAttachment,
    name: &str,
    target: DownloadTarget,
    internal: &mpsc::UnboundedSender<Internal>,
) -> Result<PathBuf, VaultError> {
    let (dir, private) = match &target {
        DownloadTarget::Export { dir } => (dir.clone(), false),
        DownloadTarget::Open => (open_dir.join(Uuid::new_v4().to_string()), true),
    };
    let io = |error: io::Error| VaultError::File(error.to_string());
    if private {
        create_private_dir(&open_dir).map_err(io)?;
        create_private_dir(&dir).map_err(io)?;
    } else {
        fs::create_dir_all(&dir).map_err(io)?;
    }
    let client = build_client(state, pinned).await?;
    let partial = dir.join(format!(".{}.part", Uuid::new_v4()));
    let outcome = async {
        let mut file = if private {
            crate::store::create_private_file(&partial)
        } else {
            fs::File::create(&partial)
        }
        .map_err(io)?;
        let mut digests = Vec::with_capacity(reference.chunk_count as usize);
        let mut decrypted = 0u64;
        for index in 0..reference.chunk_count {
            let plaintext = chunk(&client, &cache, reference, index).await?;
            digests.push(sealbook_core::attachment_chunk_digest(&plaintext));
            decrypted += plaintext.len() as u64;
            file.write_all(file_part(reference, index, &plaintext))
                .map_err(io)?;
            let _ = internal.send(Internal::Progress {
                id,
                done: index + 1,
                total: reference.chunk_count,
            });
        }
        verify_download(reference, &digests, decrypted)?;
        file.sync_all().map_err(io)?;
        Ok::<_, VaultError>(())
    }
    .await;
    if let Err(error) = outcome {
        let _ = fs::remove_file(&partial);
        return Err(error);
    }
    let destination = free_name(&dir, &safe_file_name(name));
    if let Err(error) = fs::rename(&partial, &destination) {
        let _ = fs::remove_file(&partial);
        return Err(io(error));
    }
    Ok(destination)
}

/// `name` in `dir`, or `name (2)`, `name (3)` and so on when taken, so a
/// download never replaces a file the person already has.
pub fn free_name(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, extension) = match name.rfind('.').filter(|dot| *dot > 0) {
        Some(dot) => (&name[..dot], &name[dot..]),
        None => (name, ""),
    };
    (2..)
        .map(|n| dir.join(format!("{stem} ({n}){extension}")))
        .find(|candidate| !candidate.exists())
        .expect("an unused name")
}

const MAX_NAME_BYTES: usize = 120;

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// A name that is safe to create as a file on any desktop, whatever the drive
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_leave_its_folder_or_hide_its_type() {
        for (given, expected) in [
            ("../../etc/passwd", "_.._etc_passwd"),
            ("/abs/path.txt", "_abs_path.txt"),
            ("..", "file"),
            ("", "file"),
            ("a\0b\nc.txt", "a_b_c.txt"),
            ("con", "_con"),
            ("NUL.txt", "_NUL.txt"),
            ("report. ", "report"),
            ("photo\u{202E}gpj.exe", "photo_gpj.exe"),
        ] {
            assert_eq!(safe_file_name(given), expected, "{given:?}");
        }
        let long = format!("{}.pdf", "x".repeat(400));
        let shortened = safe_file_name(&long);
        assert!(shortened.len() <= MAX_NAME_BYTES && shortened.ends_with(".pdf"));
    }

    #[test]
    fn a_taken_name_gets_a_number_and_keeps_its_extension() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), b"1").unwrap();
        assert_eq!(free_name(dir.path(), "b.txt"), dir.path().join("b.txt"));
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (2).txt"));
        fs::write(dir.path().join("a (2).txt"), b"2").unwrap();
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (3).txt"));
    }
}
